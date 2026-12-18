pub use pipe::{Server, request};
pub(crate) mod pipe {
    use crate::request::Request;
    use anyhow::{Context, Result, ensure};
    use serde_json::{Value, json};
    use std::{
        fs::{File, OpenOptions},
        io::{Error, Read, Write},
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle},
        },
        ptr::{null, null_mut},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::*,
        Security::{Authorization::*, SECURITY_ATTRIBUTES},
        Storage::FileSystem::*,
        System::Pipes::*,
    };
    const NAME: &str = r"\\.\pipe\GuardObserver.v1";
    const ACL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    const MAX: usize = 1024 * 1024;
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    fn available(f: &File) -> Result<usize> {
        let mut n = 0;
        // SAFETY: File owns the handle and n is writable for this synchronous query.
        if unsafe {
            PeekNamedPipe(
                f.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut n,
                null_mut(),
            )
        } == 0
        {
            return Err(Error::last_os_error().into());
        }
        Ok(n as usize)
    }
    pub fn request(req: &Request) -> Result<Value> {
        let mut response = call(NAME, req)?;
        // Keep the CLI/GUI completion contract without tying up the service
        // thread or the single named pipe for the duration of a WinHTTP call.
        if matches!(req, Request::CentralSyncNow) {
            let start = Instant::now();
            while let Some(id) = response["pending"].as_u64() {
                ensure!(
                    start.elapsed() < Duration::from_secs(45),
                    "central sync timeout"
                );
                std::thread::sleep(Duration::from_millis(100));
                response = call(NAME, &Request::CentralSyncResult { id })?;
            }
        }
        Ok(response)
    }
    pub(crate) fn call(name: &str, req: &Request) -> Result<Value> {
        let start = Instant::now();
        let mut f = loop {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_ANONYMOUS | SECURITY_SQOS_PRESENT)
                .open(name)
            {
                Ok(f) => break f,
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                        && start.elapsed() < Duration::from_secs(2) =>
                {
                    std::thread::sleep(Duration::from_millis(25))
                }
                Err(e) => {
                    return Err(e).context(
                        "GuardObserver IPC unavailable; check service and administrator access",
                    );
                }
            }
        };
        let data = serde_json::to_vec(req)?;
        ensure!(data.len() <= 4096, "request too large");
        // SAFETY: only changes the wait mode on this client's synchronous handle.
        if unsafe { SetNamedPipeHandleState(f.as_raw_handle(), &PIPE_NOWAIT, null(), null()) } == 0
        {
            return Err(Error::last_os_error().into());
        }
        ensure!(f.write(&data)? == data.len(), "request incomplete");
        loop {
            let n = available(&f)?;
            ensure!(n <= MAX, "response too large");
            if n > 0 {
                let mut b = vec![0; n];
                f.read_exact(&mut b)?;
                let v: Value = serde_json::from_slice(&b)?;
                if let Some(msg) = v.get("error") {
                    anyhow::bail!("{msg}")
                }
                return v.get("ok").cloned().context("invalid IPC response");
            }
            ensure!(
                start.elapsed() < Duration::from_secs(15),
                "IPC timeout; verify operation with status"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub struct Server {
        file: File,
        connected: Option<Instant>,
        answered: bool,
    }
    impl Server {
        pub fn new() -> Result<Self> {
            Self::bind(NAME, ACL)
        }
        pub(crate) fn bind(name: &str, acl: &str) -> Result<Self> {
            let mut sd = null_mut();
            // SAFETY: NUL terminated strings live through each call. Windows copies the
            // descriptor when creating the pipe; LocalFree releases the converted SDDL.
            unsafe {
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(acl).as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                ) == 0
                {
                    return Err(Error::last_os_error().into());
                }
                let sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                };
                let h = CreateNamedPipeW(
                    wide(name).as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_MESSAGE
                        | PIPE_READMODE_MESSAGE
                        | PIPE_NOWAIT
                        | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    MAX as u32,
                    4096,
                    1000,
                    &sa,
                );
                let err = Error::last_os_error();
                LocalFree(sd);
                if h == INVALID_HANDLE_VALUE {
                    return Err(err.into());
                }
                Ok(Self {
                    file: File::from_raw_handle(h),
                    connected: None,
                    answered: false,
                })
            }
        }
        pub fn is_connected(&self) -> bool {
            self.connected.is_some()
        }
        #[allow(dead_code)]
        pub fn pump(&mut self, handler: impl FnOnce(Request) -> Result<Value>) -> Result<()> {
            let _ = self.pump_activity(handler)?;
            Ok(())
        }
        pub fn pump_activity(
            &mut self,
            handler: impl FnOnce(Request) -> Result<Value>,
        ) -> Result<bool> {
            let h = self.file.as_raw_handle();
            if self.connected.is_none() {
                // SAFETY: pipe is nonblocking and not overlapped.
                if unsafe { ConnectNamedPipe(h, null_mut()) } == 0 {
                    match Error::last_os_error().raw_os_error().map(|n| n as u32) {
                        Some(ERROR_PIPE_LISTENING) => return Ok(false),
                        Some(ERROR_PIPE_CONNECTED) => {}
                        Some(ERROR_NO_DATA) => {
                            self.disconnect();
                            return Ok(true);
                        }
                        _ => return Err(Error::last_os_error().into()),
                    }
                }
                self.connected = Some(Instant::now());
            }
            if self
                .connected
                .is_some_and(|t| t.elapsed() > Duration::from_secs(5))
            {
                self.disconnect();
                return Ok(true);
            }
            match available(&self.file) {
                Ok(0) => Ok(false),
                Ok(n) if !self.answered && n <= 4096 => {
                    let mut buf = vec![0; n];
                    if self.file.read_exact(&mut buf).is_err() {
                        self.disconnect();
                        return Ok(true);
                    }
                    let response = match serde_json::from_slice(&buf)
                        .map_err(anyhow::Error::from)
                        .and_then(handler)
                    {
                        Ok(v) => json!({"ok":v}),
                        Err(e) => json!({"error":format!("{e:#}")}),
                    };
                    let mut bytes = serde_json::to_vec(&response)?;
                    if bytes.len() > MAX {
                        bytes = br#"{"error":"response too large"}"#.to_vec()
                    }
                    self.answered = true;
                    if self.file.write(&bytes).ok() != Some(bytes.len()) {
                        self.disconnect();
                    }
                    Ok(true)
                }
                _ => {
                    self.disconnect();
                    Ok(true)
                }
            }
        }
        fn disconnect(&mut self) {
            // SAFETY: the server owns the pipe for this entire connection.
            unsafe {
                DisconnectNamedPipe(self.file.as_raw_handle());
            }
            self.connected = None;
            self.answered = false;
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn roundtrip() -> Result<()> {
            let name = format!(r"\\.\pipe\GuardObserver.test.{}", std::process::id());
            let mut s = Server::bind(&name, "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)")?;
            let t = std::thread::spawn(move || -> Result<()> {
                assert_eq!(call(&name, &Request::Status)?, json!("ready"));
                assert!(
                    call(&name, &Request::Sync)
                        .unwrap_err()
                        .to_string()
                        .contains("rejected")
                );
                Ok(())
            });
            while !t.is_finished() {
                s.pump(|q| {
                    if q == Request::Status {
                        Ok(json!("ready"))
                    } else {
                        anyhow::bail!("rejected")
                    }
                })?;
                std::thread::sleep(Duration::from_millis(5));
            }
            t.join().unwrap()
        }
    }
}
