use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use spora_sec::{Client, Invitation, transport::HttpTransport};
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    about = "SEC-01 libsignal prototype. External security review pending; artificial test messages only."
)]
struct Args {
    #[arg(long)]
    profile: PathBuf,
    /// Explicit insecure file key for automated tests; never a fallback for DPAPI.
    #[arg(long)]
    allow_test_key: bool,
    #[arg(long)]
    ca: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Init,
    Identity,
    Status,
    Messages,
    Timeline {
        #[arg(long)]
        peer: String,
    },
    Routes {
        #[arg(long)]
        message: String,
    },
    Queues,
    Queue {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        provisioning_token_file: PathBuf,
        #[arg(long)]
        existing_queue: Option<String>,
    },
    Invite {
        #[arg(long)]
        request: String,
        #[arg(long)]
        for_fingerprint: String,
        #[arg(long, value_delimiter = ',')]
        queues: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    Import {
        #[arg(long)]
        invitation: PathBuf,
        #[arg(long)]
        expected_fingerprint: String,
        #[arg(long)]
        conversation: String,
    },
    Send {
        #[arg(long)]
        request: String,
        #[arg(long, value_delimiter = ',')]
        peers: Vec<String>,
        #[arg(
            long,
            required_unless_present = "text_stdin",
            conflicts_with = "text_stdin"
        )]
        text: Option<String>,
        #[arg(long)]
        text_stdin: bool,
    },
    Dispatch,
    Fetch {
        #[arg(long, default_value_t = 32)]
        limit: usize,
    },
    Consume,
    Apply,
    Receipts,
    Tick,
    Watch {
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(250..=60000))]
        interval_ms: u64,
    },
    RetryAttention,
    ResumeSource {
        #[arg(long)]
        queue: String,
    },
    Gc {
        #[arg(long)]
        prune_expired_history: bool,
    },
}
fn output(value: impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
fn main() {
    if let Err(error) = run(Args::parse()) {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
fn run(args: Args) -> Result<()> {
    if matches!(args.command, Command::Init) {
        let c = Client::create(&args.profile, args.allow_test_key)?;
        return output(
            serde_json::json!({"device":c.device()?,"fingerprint":c.device()?.fingerprint(),"external_review":"pending"}),
        );
    }
    let mut c = Client::open(&args.profile, args.allow_test_key)?;
    let now = spora_core::now_ms();
    match args.command {
        Command::Init => unreachable!(),
        Command::Identity => output(
            serde_json::json!({"device":c.device()?,"fingerprint":c.device()?.fingerprint()}),
        ),
        Command::ResumeSource { queue } => {
            c.resume_source(&queue)?;
            output(c.queues()?)
        }
        Command::Gc {
            prune_expired_history,
        } => {
            c.gc(now, prune_expired_history)?;
            output(c.status()?)
        }
        Command::Status => output(c.status()?),
        Command::Timeline { peer } => output(c.timeline(&peer, now)?),
        Command::Messages => output(c.messages()?),
        Command::Routes { message } => {
            let jobs: Vec<_> = c.outgoing()?.into_iter().filter(|j| j.message_id == message)
                .map(|j| serde_json::json!({"service": j.route.route.service_id, "device": j.peer,
                    "delivery_id":j.delivery_id,"expires_at_ms":j.put.expires_at_ms,"stored":j.relay_stored}))
                .collect();
            output(jobs)
        }
        Command::Queues => output(c.queues()?),
        Command::Invite {
            request,
            for_fingerprint,
            queues,
            output: path,
        } => {
            let inv = c.invite_routes(&request, &for_fingerprint, now, &queues)?;
            // The transaction precedes file output. A lost output is safely re-exported
            // with the same request ID without allocating another prekey.
            let bytes = serde_json::to_vec_pretty(&inv)?;
            if path.exists() {
                ensure!(
                    std::fs::read(&path)? == bytes,
                    "output already exists with different invitation"
                );
            } else {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(path)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
            }
            output(serde_json::json!({"invitation_id":inv.body.invitation_id,"bytes":bytes.len()}))
        }
        Command::Import {
            invitation,
            expected_fingerprint,
            conversation,
        } => {
            ensure!(
                std::fs::metadata(&invitation)?.len() <= 65536,
                "invitation too large"
            );
            let inv: Invitation = serde_json::from_slice(&std::fs::read(invitation)?)?;
            output(c.import(inv, &expected_fingerprint, &conversation, now)?)
        }
        Command::Send {
            request,
            peers,
            text,
            text_stdin: _,
        } => {
            let text = match text {
                Some(value) => value,
                None => {
                    let mut value = String::new();
                    std::io::stdin()
                        .lock()
                        .take(4097)
                        .read_to_string(&mut value)?;
                    ensure!(value.len() <= 4096, "text exceeds 4096 UTF-8 bytes");
                    value
                }
            };
            output(c.send(&request, &peers, &text, now)?)
        }
        Command::Apply => output(c.apply(now)?),
        Command::Receipts => output(c.prepare_receipts(now)?),
        Command::RetryAttention => {
            c.retry_attention()?;
            output(c.status()?)
        }
        command => {
            let t = HttpTransport::new(args.ca.as_deref())?;
            match command {
                Command::Queue {
                    endpoint,
                    provisioning_token_file,
                    existing_queue,
                } => {
                    let service = t.service_id(&endpoint)?;
                    let queue = match existing_queue {
                        Some(q) => q,
                        None => c.add_source(&service, &endpoint)?,
                    };
                    let token = std::fs::read_to_string(provisioning_token_file)?;
                    // Queue capabilities are committed before the idempotent network request.
                    t.provision(&endpoint, token.trim(), &c.queue_request(&queue)?)?;
                    output(queue)
                }
                Command::Dispatch => output(c.dispatch(&t, now)?),
                Command::Fetch { limit } => output(c.fetch_limit(&t, now, limit)?),
                Command::Consume => output(c.consume(&t, now)?),
                Command::Tick => {
                    c.tick(&t)?;
                    output(c.status()?)
                }
                Command::Watch { interval_ms } => {
                    let lock = std::fs::OpenOptions::new()
                        .create(true)
                        .truncate(false)
                        .read(true)
                        .write(true)
                        .open(args.profile.join("worker.lock"))?;
                    fs2::FileExt::try_lock_exclusive(&lock)
                        .context("cannot start delivery worker: profile worker lock unavailable")?;
                    loop {
                        c.tick(&t)?;
                        std::thread::sleep(Duration::from_millis(interval_ms));
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}
