//! The agent as a service. Windows has no file for it: the program registers
//! itself and starts when the service manager calls it.
use std::{
    env, io,
    sync::{LazyLock, OnceLock},
    thread::sleep,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use windows_service::{
    Error, define_windows_service,
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

pub const NAME: &str = "abyssd";
/// The argument that the service manager starts the program with.
pub const ARGUMENT: &str = "service";

/// What the program does as a service. It returns a code for a failure.
type Main = fn() -> u32;

static MAIN: OnceLock<Main> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
static STOP: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::Sender::new(false));

fn plain(error: Error) -> io::Error {
    match error {
        Error::Winapi(error) => error,
        error => io::Error::other(error),
    }
}

/// Resolves when the service manager or a shutdown asks for the end.
pub async fn stopped() {
    let _ = STOP.subscribe().wait_for(|stop| *stop).await;
}

/// Hands the process over to the service manager until `main` returns. Fails
/// if somebody else has started it.
pub fn run(main: Main) -> io::Result<()> {
    let _ = MAIN.set(main);
    service_dispatcher::start(NAME, entry).map_err(plain)
}

define_windows_service!(entry, serve);

fn report(state: ServiceState, exit_code: ServiceExitCode) {
    let (controls_accepted, wait_hint) = match state {
        ServiceState::Running => (
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            Duration::ZERO,
        ),
        // Longer than the agent takes to end its connections.
        ServiceState::StopPending => (ServiceControlAccept::empty(), Duration::from_secs(10)),
        _ => (ServiceControlAccept::empty(), Duration::ZERO),
    };
    if let Some(service) = STATUS.get() {
        let _ = service.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted,
            exit_code,
            checkpoint: 0,
            wait_hint,
            process_id: None,
        });
    }
}

fn serve(_: Vec<std::ffi::OsString>) {
    let Some(main) = MAIN.get() else { return };
    let events = |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            report(ServiceState::StopPending, ServiceExitCode::NO_ERROR);
            STOP.send_replace(true);
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(service) = service_control_handler::register(NAME, events) else {
        return;
    };
    let _ = STATUS.set(service);
    report(ServiceState::Running, ServiceExitCode::NO_ERROR);
    // The recovery actions below also apply to a failure that is reported.
    report(
        ServiceState::Stopped,
        match main() {
            0 => ServiceExitCode::NO_ERROR,
            code => ServiceExitCode::ServiceSpecific(code),
        },
    );
}

fn open(access: ServiceAccess) -> io::Result<Option<Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(plain)?;
    match manager.open_service(NAME, access) {
        Ok(service) => Ok(Some(service)),
        // ERROR_SERVICE_DOES_NOT_EXIST
        Err(Error::Winapi(error)) if error.raw_os_error() == Some(1060) => Ok(None),
        Err(error) => Err(plain(error)),
    }
}

/// Registers this executable, or updates what an earlier version has
/// registered. Start the service separately.
pub fn install() -> io::Result<()> {
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: "Abyss agent".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: env::current_exe()?,
        launch_arguments: vec![ARGUMENT.into()],
        // The firewall engine, and the network stack.
        dependencies: ["BFE", "Tcpip", "nsi"]
            .map(|name| ServiceDependency::Service(name.into()))
            .into(),
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START;
    let service = match open(access)? {
        Some(service) => {
            service.change_config(&info).map_err(plain)?;
            service
        }
        None => ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)
            .and_then(|manager| manager.create_service(&info, access))
            .map_err(plain)?,
    };
    let again = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(5),
    };
    let recovery = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![again; 3]),
    };
    service
        .set_description("Mesh network and internet exit of this computer")
        .and_then(|()| service.update_failure_actions(recovery))
        .and_then(|()| service.set_failure_actions_on_non_crash_failures(true))
        .map_err(plain)
}

/// Ends the service, if it is there, and waits for its process.
pub fn stop() -> io::Result<()> {
    let Some(service) = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)? else {
        return Ok(());
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let state = service.query_status().map_err(plain)?.current_state;
        match state {
            ServiceState::Stopped => return Ok(()),
            // A service that is about to start refuses this.
            ServiceState::Running => {
                let _ = service.stop();
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        sleep(Duration::from_millis(200));
    }
}

/// Starts the service and checks that it stays.
pub fn start() -> io::Result<()> {
    let service = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?.ok_or(io::ErrorKind::NotFound)?;
    service.start::<&str>(&[]).map_err(plain)?;
    sleep(Duration::from_secs(2));
    if service.query_status().map_err(plain)?.current_state != ServiceState::Running {
        return Err(io::Error::other("the service has stopped again"));
    }
    Ok(())
}

/// Removes the registration of a stopped service.
pub fn remove() -> io::Result<()> {
    match open(ServiceAccess::DELETE)? {
        Some(service) => service.delete().map_err(plain),
        None => Ok(()),
    }
}
