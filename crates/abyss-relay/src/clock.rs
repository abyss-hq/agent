//! The clocks and timers of tokio. A Worker has no tokio runtime, there they
//! are those of JavaScript.
#[cfg(not(target_arch = "wasm32"))]
pub use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(not(target_arch = "wasm32"))]
pub use tokio::time::{Instant, sleep, timeout};

#[cfg(target_arch = "wasm32")]
pub use js::{sleep, timeout};
#[cfg(target_arch = "wasm32")]
pub use web_time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(target_arch = "wasm32")]
mod js {
    use std::{io, time::Duration};
    use worker::Delay;

    pub async fn sleep(time: Duration) {
        Delay::from(time).await;
    }

    pub async fn timeout<T>(time: Duration, work: impl Future<Output = T>) -> io::Result<T> {
        tokio::select! {
            biased;
            done = work => Ok(done),
            () = sleep(time) => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}
