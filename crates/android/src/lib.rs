//! JNI layer of the Android app: the `external` functions of
//! `mobile/android/app/src/main/kotlin/io/github/fsadannn/oxiwg/Engine.kt`.
//!
//! Only control goes through here; packets never leave Rust. The app has one tunnel at a time,
//! as Android does, so it lives in a static instead of behind a handle Kotlin could misuse.
//! It builds on any Unix, which lets its test run on a desktop JVM.
#![cfg(unix)]
#![allow(unsafe_code)]

use std::net::IpAddr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, MutexGuard};

use jni::errors::ErrorPolicy;
use jni::objects::{JClass, JObject, JString};
use jni::refs::Global;
use jni::sys::jint;
use jni::{AttachConfig, Env, EnvUnowned, JValue, JavaVM, jni_mangle, jni_sig, jni_str};
use oxiwg_config::TunnelConfig;
use oxiwg_mobile::{Host, Profile, State, Tunnel};

static TUNNEL: Mutex<Option<Tunnel>> = Mutex::new(None);

fn tunnel() -> MutexGuard<'static, Option<Tunnel>> {
    TUNNEL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stopping waits for the tunnel's threads, so the lock is let go of first.
fn stop_current() {
    let current = tunnel().take();
    drop(current);
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Jni(#[from] jni::errors::Error),
    #[error("{0}")]
    Config(#[from] oxiwg_config::ParseError),
    #[error("{0}")]
    Message(String),
}

/// Errors and panics become a `RuntimeException` with just the message, to show as it is.
#[derive(Debug)]
struct Throw;

impl<T: Default> ErrorPolicy<T, Error> for Throw {
    type Captures<'local: 'native, 'native> = ();

    fn on_error<'local: 'native, 'native>(
        env: &mut Env<'local>,
        _: &mut Self::Captures<'local, 'native>,
        err: Error,
    ) -> jni::errors::Result<T> {
        if !env.exception_check() {
            // Returns an error to say it threw, which is the point here.
            let _ = env.throw(err.to_string());
        }
        Ok(T::default())
    }

    fn on_panic<'local: 'native, 'native>(
        env: &mut Env<'local>,
        _: &mut Self::Captures<'local, 'native>,
        _: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        let _ = env.throw("internal error in the engine");
        Ok(T::default())
    }
}

/// The app's `EngineHost`.
struct JavaHost(Global<JObject<'static>>);

impl JavaHost {
    /// Runs `f` with this thread attached to the VM. A failed call, or an exception thrown by
    /// the app, counts as "no".
    fn call<T: Default>(&self, f: impl FnOnce(&mut Env<'_>) -> Result<T, Error>) -> T {
        JavaVM::singleton()
            .map_err(Error::from)
            .and_then(|vm| {
                // Attaching renames the thread otherwise. Only the monitor isn't attached yet.
                let config = || AttachConfig::new().thread_name(jni_str!("oxiwg-monitor"));
                vm.attach_current_thread_with_config(config, None, f)
            })
            .unwrap_or_default()
    }
}

impl Host for JavaHost {
    fn protect(&self, socket: RawFd) -> bool {
        self.call(|env| {
            let args = [JValue::Int(socket)];
            let ok = env.call_method(&self.0, jni_str!("protect"), jni_sig!("(I)Z"), &args)?;
            Ok(ok.z()?)
        })
    }

    fn resolve(&self, host: &str) -> Option<IpAddr> {
        self.call(|env| {
            let host = env.new_string(host)?;
            let found = env.call_method(
                &self.0,
                jni_str!("resolve"),
                jni_sig!("(Ljava/lang/String;)Ljava/lang/String;"),
                &[JValue::Object(&host)],
            )?;
            let found = found.l()?;
            if found.is_null() {
                return Ok(None);
            }
            let found = env.cast_local::<JString>(found)?.try_to_string(env)?;
            Ok(found.parse().ok())
        })
    }

    fn state_changed(&self, state: State) {
        self.call(|env| {
            let state = env.new_string(state.as_str())?;
            env.call_method(
                &self.0,
                jni_str!("stateChanged"),
                jni_sig!("(Ljava/lang/String;)V"),
                &[JValue::Object(&state)],
            )?;
            Ok(())
        })
    }
}

fn json(value: &impl serde::Serialize) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|e| Error::Message(e.to_string()))
}

/// What the app needs from a `.conf` to set the VPN up, as JSON. Throws if it isn't valid.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn describe<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, conf: JString<'l>) -> JString<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let config: TunnelConfig = conf.try_to_string(env)?.parse()?;
        Ok(env.new_string(json(&Profile::from(&config))?)?)
    })
    .resolve::<Throw>()
}

/// Starts the tunnel on the TUN `fd` and owns it from then on, also if it throws.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn start<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, fd: jint, conf: JString<'l>, host: JObject<'l>) {
    env.with_env(|env| -> Result<_, Error> {
        if fd < 0 {
            return Err(Error::Message("no TUN interface".into()));
        }
        // SAFETY: the app detached the descriptor from its ParcelFileDescriptor for us.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let config: TunnelConfig = conf.try_to_string(env)?.parse()?;
        let host = Arc::new(JavaHost(env.new_global_ref(host)?));
        let mtu = Profile::from(&config).mtu;
        // Never two at once: the old one's TUN was replaced by the new one.
        stop_current();
        // Not under the lock: it may look names up, and `status` runs on the UI thread.
        let started = Tunnel::start(fd, mtu, config, host).map_err(|e| Error::Message(e.to_string()))?;
        *tunnel() = Some(started);
        Ok(())
    })
    .resolve::<Throw>()
}

/// Stops the tunnel and closes its TUN. Does nothing without one.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn stop<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>) {
    env.with_env(|_| -> Result<_, Error> {
        stop_current();
        Ok(())
    })
    .resolve::<Throw>()
}

#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn network_changed<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>) {
    env.with_env(|_| -> Result<_, Error> {
        if let Some(t) = tunnel().as_ref() {
            t.network_changed();
        }
        Ok(())
    })
    .resolve::<Throw>()
}

/// The running tunnel's status as JSON, or `null`.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn status<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>) -> JString<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let status = tunnel().as_ref().map(Tunnel::status);
        match status {
            Some(s) => Ok(env.new_string(json(&s)?)?),
            None => Ok(JString::null()),
        }
    })
    .resolve::<Throw>()
}

/// Starts writing the log to the file `path`.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn init_logging<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, path: JString<'l>) {
    env.with_env(|env| -> Result<_, Error> {
        let path = path.try_to_string(env)?;
        oxiwg_mobile::init_logging(path.as_ref()).map_err(|e| Error::Message(e.to_string()))
    })
    .resolve::<Throw>()
}

/// Adds a line to the log.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn log<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, text: JString<'l>) {
    env.with_env(|env| -> Result<_, Error> {
        oxiwg_mobile::app_log(&text.try_to_string(env)?);
        Ok(())
    })
    .resolve::<Throw>()
}

/// The whole log.
#[jni_mangle("io.github.fsadannn.oxiwg.Engine")]
pub fn read_log<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>) -> JString<'l> {
    env.with_env(|env| -> Result<_, Error> { Ok(env.new_string(oxiwg_mobile::read_log())?) })
        .resolve::<Throw>()
}
