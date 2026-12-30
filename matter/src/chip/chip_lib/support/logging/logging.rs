use super::constants::LogCategory;
use super::constants::LogModule;
use crate::chip::platform::log_v;

use core::fmt;

/*
 * Macros
 */
#[macro_export]
macro_rules! chip_internal_log {
    ($mod:ident, $cat:ident, $msg: expr $(, $args: expr)*) => {
        crate::chip_internal_log_impl!($mod,
            //crate::chip::logging::LogCategory::from_str(concat!(stringify!(KLogCategory), stringify!($cat))).unwrap(),
            concat!(stringify!(KLogCategory), stringify!($cat)).parse().unwrap(),
            $msg $(, $args)*)
    };
}

#[macro_export]
macro_rules! chip_internal_log_impl {
    ($mod:ident, $cat:expr, $msg: expr $(, $args: expr)*) => {
        if crate::chip::logging::is_category_enabled($cat) {
            crate::chip::logging::log(
                //crate::chip::logging::LogModule::from_str(concat!(stringify!(KLogModule), stringify!($mod))).unwrap(),
                concat!(stringify!(KLogModule), stringify!($mod)).parse().unwrap(),
                $cat,
                format_args!($msg $(, $args)*));
        }
    };
}

#[cfg(feature = "chip_error_logging")]
#[macro_export]
macro_rules! chip_log_error {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {
        crate::chip_internal_log!($mod, Error, $msg $(, $args)*)
    };
}

#[cfg(not(feature = "chip_error_logging"))]
#[macro_export]
macro_rules! chip_log_error {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {};
}

#[cfg(feature = "chip_progress_logging")]
#[macro_export]
macro_rules! chip_log_progress {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {
        crate::chip_internal_log!($mod, Progress, $msg $(, $args)*)
    };
}

#[cfg(not(feature = "chip_progress_logging"))]
#[macro_export]
macro_rules! chip_log_progress {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {};
}

#[cfg(feature = "chip_detail_logging")]
#[macro_export]
macro_rules! chip_log_detail {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {
        crate::chip_internal_log!($mod, Detail, $msg $(, $args)*)
    };
}

#[cfg(not(feature = "chip_detail_logging"))]
#[macro_export]
macro_rules! chip_log_detail {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {};
}

#[cfg(feature = "chip_automation_logging")]
#[macro_export]
macro_rules! chip_log_automation {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {
        crate::chip_internal_log!($mod, Automation, $msg $(, $args)*)
    };
}

#[cfg(not(feature = "chip_automation_logging"))]
#[macro_export]
macro_rules! chip_log_automation {
    ($mod:ident, $msg: expr $(, $args: expr)*) => {};
}

pub type LogRedirectCallback = Option<fn(&str, LogCategory, fmt::Arguments) -> ()>;

#[cfg(feature = "chip_log_filtering")]
static mut LOG_FILTER: LogCategory = LogCategory::KLogCategoryMax;

static mut LOG_REDIRECT_CB: LogRedirectCallback = None;
static MODULENAMES: [&'static str; LogModule::KLogModuleMax as usize] = [
    "-",   // None
    "IN",  // Inet
    "BLE", // BLE
    "ML",  // MessageLayer
    "SM",  // SecurityManager
    "EM",  // ExchangeManager
    "TLV", // TLV
    "ASN", // ASN1
    "CR",  // Crypto
    "CTL", // Controller
    "AL",  // Alarm
    "SC",  // SecureChannel
    "BDX", // BulkDataTransfer
    "DMG", // DataManagement
    "DC",  // DeviceControl
    "DD",  // DeviceDescription
    "ECH", // Echo
    "FP",  // FabricProvisioning
    "NP",  // NetworkProvisioning
    "SD",  // ServiceDirectory
    "SP",  // ServiceProvisioning
    "SWU", // SoftwareUpdate
    "FS",  // FailSafe
    "TS",  // TimeService
    "HB",  // Heartbeat
    "CSL", // chipSystemLayer
    "EVL", // Event Logging
    "SPT", // Support
    "TOO", // chipTool
    "ZCL", // Zcl
    "SH",  // Shell
    "DL",  // DeviceLayer
    "SPL", // SetupPayload
    "SVR", // AppServer
    "DIS", // Discovery
    "IM",  // InteractionModel
    "TST", // Test
    "OSS", // OperationalSessionSetup
    "ATM", // Automation
    "CSM", // CASESessionManager
];
fn get_module_name(module: LogModule) -> &'static str {
    if module < LogModule::KLogModuleMax {
        return MODULENAMES[module as usize];
    }
    return MODULENAMES[LogModule::KLogModuleNotSpecified as usize];
}

pub fn set_log_redirect_callback(cb: LogRedirectCallback) {
    unsafe {
        LOG_REDIRECT_CB = cb;
    }
}

#[cfg(not(feature = "chip_log_filtering"))]
pub fn get_log_filter() -> u8 {
    return LogCategory::KLogCategoryMax as u8;
}

#[cfg(feature = "chip_log_filtering")]
pub fn get_log_filter() -> u8 {
    return LOG_FILTER;
}

#[cfg(feature = "chip_log_filtering")]
pub fn set_log_filter(category: u8) {
    LOG_FILTER = category;
}

#[cfg(not(feature = "chip_log_filtering"))]
pub fn set_log_filter(_category: u8) {}

pub fn log(module: LogModule, category: LogCategory, args: fmt::Arguments) {
    let module_name = get_module_name(module);
    unsafe {
        let redirect = LOG_REDIRECT_CB.clone();

        if redirect.is_none() == true {
            log_v(module_name, category, args);
        } else {
            redirect.unwrap()(module_name, category, args);
        }
    }
}

/*
pub fn log_byte_span(module: u8, category: u8, args: fmt::Arguments) {
}
*/

#[cfg(feature = "chip_log_filtering")]
pub fn is_category_enabled(category: LogCategory) -> bool {
    return category <= gLogFilter;
}

#[cfg(not(feature = "chip_log_filtering"))]
pub fn is_category_enabled(_category: LogCategory) -> bool {
    return true;
}

#[cfg(test)]
mod test {
    use super::*;
    use std::*;

    mod new {
        use super::super::*;
        use crate::chip::chip_lib::support::logging::constants::LogCategory;
        use crate::chip::chip_lib::support::logging::constants::LogModule;
        use core::str::FromStr;
        use std::*;

        #[test]
        fn test_print() {
            //log(LogModule::KLogModuleInet, 2, format_args!("{}", 123));
            //chip_internal_log_impl!(Inet, Progress, "P {}", 123);
            //chip_internal_log!(Inet, Progress, "P {}", 123);
            chip_log_error!(Inet, "P {}", 123);
            assert_eq!(1, 1);
        }
    }
}
