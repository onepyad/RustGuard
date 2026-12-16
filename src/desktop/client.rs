use crate::request::Request;
use anyhow::{Context, Result};
use serde_json::Value;
use std::{
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    thread,
    time::Duration,
};

#[derive(Debug)]
pub struct Snapshot {
    pub status: Value,
    pub blocked: Value,
    pub lists: Value,
    pub history: Value,
}

pub struct Client {
    commands: SyncSender<Request>,
    replies: Receiver<Result<Snapshot>>,
}

impl Client {
    pub fn new() -> Self {
        Self::spawn(crate::ipc::request, Duration::from_secs(4))
    }

    /// True means queued. The service result arrives through poll().
    pub fn send(&self, q: Request) -> bool {
        self.commands.try_send(q).is_ok()
    }

    pub fn poll(&self) -> Option<Result<Snapshot>> {
        self.replies.try_recv().ok()
    }

    pub(super) fn spawn(
        mut request: impl FnMut(&Request) -> Result<Value> + Send + 'static,
        interval: Duration,
    ) -> Self {
        let (commands, incoming) = mpsc::sync_channel(4);
        let (outgoing, replies) = mpsc::sync_channel(2);
        // Keep all pipe calls off the window thread. Dropping the client closes
        // both channels, including a worker blocked on publishing a snapshot.
        thread::spawn(move || {
            let mut action = Request::Status;
            loop {
                let result = (|| -> Result<Snapshot> {
                    // Automatic refresh always uses Status. Never replay a
                    // mutation, including after an ambiguous IPC timeout.

                    let outcome = if action != Request::Status {
                        Some(request(&action))
                    } else {
                        None
                    };
                    let mut status = request(&Request::Status).context("Service status")?;
                    if status.is_object() {
                        match outcome {
                            Some(Err(e)) => {
                                status["command_error"] = Value::String(format!("{e:#}"))
                            }
                            Some(Ok(_)) if matches!(action, Request::Configure { .. }) => {
                                status["saved"] = Value::Bool(true)
                            }
                            _ => {}
                        }
                    }
                    Ok(Snapshot {
                        status,
                        blocked: request(&Request::Blocked).context("Blocked addresses")?,
                        lists: request(&Request::Lists).context("Address lists")?,
                        history: request(&Request::History { limit: 250 }).context("Event log")?,
                    })
                })();
                if outgoing.send(result).is_err() {
                    break;
                }
                action = match incoming.recv_timeout(interval) {
                    Ok(q) => q,
                    Err(RecvTimeoutError::Timeout) => Request::Status,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
            }
        });
        Self { commands, replies }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refresh_is_read_only_and_sync_runs_once() {
        let mut syncs = 0;
        let client = Client::spawn(
            move |q| {
                match q {
                    Request::Sync => syncs += 1,
                    Request::Status
                    | Request::Blocked
                    | Request::Lists
                    | Request::History { .. } => {}
                    _ => panic!("unsolicited mutation"),
                }
                Ok(json!(syncs))
            },
            Duration::from_secs(60),
        );
        let next = || {
            client
                .replies
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap()
        };
        assert_eq!(next().status, 0);
        assert!(client.send(Request::Sync));
        assert_eq!(next().blocked, 1);
        assert!(client.send(Request::Status));
        assert_eq!(next().history, 1);
    }

    #[test]
    fn reconnects_automatically_after_read_error() {
        let mut offline = true;
        let client = Client::spawn(
            move |_| {
                if std::mem::take(&mut offline) {
                    anyhow::bail!("offline");
                }
                Ok(json!("online"))
            },
            Duration::from_millis(10),
        );
        let next = || client.replies.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(next().is_err());
        assert_eq!(next().unwrap().lists, "online");
    }
}
