use core::fmt;

#[cfg(not(feature = "chip_config_error_source"))]

pub type StorageType = u32;
pub type ValueType = StorageType;
pub type FormatType = StorageType;
pub type ChipErrorResult = Result<(), ChipError>;

#[repr(u8)]
pub enum Range {
    KSdk = 0x0,        //< CHIP SDK errors.
    KOs = 0x1,         //< Encapsulated OS errors, other than POSIX errno.
    KPosix = 0x2,      //< Encapsulated POSIX errno values.
    KLwIP = 0x3,       //< Encapsulated LwIP errors.
    KOpenThread = 0x4, //< Encapsulated OpenThread errors.
    KPlatform = 0x5,   //< Platform-defined encapsulation.
    KLastRange = 0x6,
}

#[repr(u8)]
pub enum SdkPart {
    KCore = 0,            //< SDK core errors.
    KInet = 1,            //< Inet layer errors; see <inet/InetError.h>.
    KDevice = 2,          //< Device layer errors; see <platform/CHIPDeviceError.h>.
    KASN1 = 3,            //< ASN1 errors; see <asn1/ASN1Error.h>.
    KBLE = 4,             //< BLE layer errors; see <ble/BleError.h>.
    KIMGlobalStatus = 5,  //< Interaction Model global status code.
    KIMClusterStatus = 6, //< Interaction Model cluster-specific status code.
    KApplication = 7,     //< Application-defined errors; see CHIP_APPLICATION_ERROR
}

#[cfg(feature = "chip_config_error_source")]
macro_rules! chip_initialize_error_source {
    ($e:expr, $f:expr, $l:expr) => {
        Self {
            m_error: $e,
            m_file: $f,
            m_line: $l,
        }
    };
}
#[macro_export]
macro_rules! chip_ok {
    () => {
        Ok(())
    };
}

#[cfg(feature = "chip_config_error_source")]
macro_rules! chip_sdk_error {
    ($part:expr, $code:expr) => {
        crate::chip::chip_lib::core::chip_error::ChipError::new_error_error_source(
            crate::chip::chip_lib::core::chip_error::ChipError::make_integer_with_part_code(
                $part, $code,
            ),
            file!(),
            line!(),
        )
    };
}

#[cfg(feature = "chip_config_error_source")]
#[macro_export]
macro_rules! chip_no_error {
    () => {
        crate::chip::chip_lib::core::chip_error::ChipError::new_error_error_source(
            0
            file!(),
            line!())
    };
}

#[cfg(not(feature = "chip_config_error_source"))]
macro_rules! chip_initialize_error_source {
    ($e:expr, $_f:expr, $_l:expr) => {
        Self { m_error: $e }
    };
}

#[cfg(not(feature = "chip_config_error_source"))]
#[macro_export]
macro_rules! chip_sdk_error {
    ($part:expr, $code:expr) => {
        crate::chip::chip_lib::core::chip_error::ChipError::new_error(
            crate::chip::chip_lib::core::chip_error::ChipError::make_integer_with_part_code(
                $part, $code,
            ),
        )
    };
}

#[cfg(not(feature = "chip_config_error_source"))]
#[macro_export]
macro_rules! chip_no_error {
    () => {
        crate::chip::chip_lib::core::chip_error::ChipError::new_error(0)
    };
}

#[macro_export]
macro_rules! chip_core_error {
    ($e:expr) => {
        crate::chip_sdk_error!(
            crate::chip::chip_lib::core::chip_error::SdkPart::KCore,
            ($e)
        )
    };
}

#[derive(Debug, Copy, Clone)]
pub struct ChipError {
    m_error: StorageType,
    #[cfg(feature = "chip_config_error_source")]
    m_file: &'static str,
    #[cfg(feature = "chip_config_error_source")]
    m_line: u32,
}

impl fmt::Display for ChipError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ChipError ( error: {}", self.m_error)?;
        #[cfg(feature = "chip_config_error_source")]
        {
            write!(f, ", file: {}", self.m_file)?;
            write!(f, ", line: {}", self.m_line)?;
        }
        write!(f, " )")
    }
}

impl PartialEq for ChipError {
    fn eq(&self, other: &Self) -> bool {
        self.m_error == other.m_error
    }
}

impl Eq for ChipError {}

// Currently, Rust cannot use generic template parameter in a const operation.....
// So we just use make_integer directly for now.
/*
pub struct SdkErrorConstant<const PART: u8, const SCODE: StorageType>;

impl<const PART: u8, const SCODE: StorageType> SdkErrorConstant<PART, SCODE>
where
    [(); {
        chip_static_assert!(ChipError::fits_in_field(ChipError::K_SDKPART_LENGTH, PART), "part is too large");
        chip_static_assert!(ChipError::fits_in_field(ChipError::K_SDKCODE_LENGTH, SCODE), "code is too large");
        chip_static_assert!(ChipError::make_integer_with_part_code(PART, SCODE) != 0, "value is zero");
        0
    }]: Sized,
{
    pub const VALUE: u32 = ChipError::make_integer_with_part_code(PART, SCODE);
}

impl<const PART: u8, const SCODE: StorageType> SdkErrorConstant<PART, SCODE>
{
    pub const VALUE: u32 = {
        chip_static_assert!(ChipError::fits_in_field(ChipError::K_SDKPART_LENGTH, PART), "part is too large");
        chip_static_assert!(ChipError::fits_in_field(ChipError::K_SDKCODE_LENGTH, SCODE), "code is too large");
        chip_static_assert!(ChipError::make_integer_with_part_code(PART, SCODE) != 0, "value is zero");

        ChipError::make_integer_with_part_code(PART, SCODE)
    };
}
*/

impl ChipError {
    const K_RANGE_START: i32 = 24;
    //const K_RANGE_LENGTH: i32 = 8;
    const K_VALUE_START: i32 = 0;
    const K_VALUE_LENGTH: i32 = 24;

    const K_SDKPART_START: i32 = 8;
    pub const K_SDKPART_LENGTH: i32 = 3;
    const K_SDKCODE_START: i32 = 0;
    pub const K_SDKCODE_LENGTH: i32 = 8;

    pub const fn fits_in_field(length: u32, value: StorageType) -> bool {
        return value < (1u32 << length);
    }

    const fn make_mask(start: u32, length: u32) -> StorageType {
        return ((1u32 << length) - 1) << start;
    }

    const fn make_field(start: u32, value: StorageType) -> StorageType {
        return value << start;
    }

    const fn make_integer_with_range_value(range: Range, value: StorageType) -> StorageType {
        return ChipError::make_field(Self::K_RANGE_START as u32, range as StorageType)
            | ChipError::make_field(Self::K_VALUE_START as u32, value as StorageType);
    }

    pub const fn make_integer_with_part_code(part: SdkPart, code: u8) -> StorageType {
        return Self::make_integer_with_range_value(
            Range::KSdk,
            Self::make_field(Self::K_SDKPART_START as u32, part as StorageType),
        ) | Self::make_field(Self::K_SDKCODE_START as u32, code as StorageType);
    }

    pub const fn new_range_value(range: Range, value: ValueType) -> Self {
        return ChipError::new_range_value_error_source(range, value, "", 0);
    }

    #[allow(unused_variables)]
    pub const fn new_range_value_error_source(
        range: Range,
        value: ValueType,
        file: &'static str,
        line: u32,
    ) -> Self {
        chip_initialize_error_source!(
            Self::make_integer_with_range_value(
                range,
                value & Self::make_mask(0, Self::K_VALUE_LENGTH as u32)
            ),
            file,
            line
        )
    }

    pub const fn new_part_code(part: SdkPart, code: u8) -> Self {
        return Self::new_part_code_error_source(part, code, "", 0);
    }

    #[allow(unused_variables)]
    pub const fn new_part_code_error_source(
        part: SdkPart,
        code: u8,
        file: &'static str,
        line: u32,
    ) -> Self {
        chip_initialize_error_source!(Self::make_integer_with_part_code(part, code), file, line)
    }

    pub const fn new_error(error: StorageType) -> Self {
        return Self::new_error_error_source(error, "", 0);
    }

    #[allow(unused_variables)]
    pub const fn new_error_error_source(error: StorageType, file: &'static str, line: u32) -> Self {
        chip_initialize_error_source!(error, file, line)
    }

    pub const fn as_integer(&self) -> StorageType {
        return self.m_error;
    }

    pub const fn is_success(&self) -> bool {
        return self.m_error == 0;
    }

    pub const fn format(&self) -> FormatType {
        return self.m_error;
    }
}

// start to create all the error code

#[macro_export]
macro_rules! chip_error_sending_blocked {
    () => {
        crate::chip_core_error!(0x01)
    };
}

#[macro_export]
macro_rules! chip_error_incorrect_state {
    () => {
        crate::chip_core_error!(0x03)
    };
}

#[macro_export]
macro_rules! chip_error_message_too_long {
    () => {
        crate::chip_core_error!(0x04)
    };
}

#[macro_export]
macro_rules! chip_error_too_many_peer_nodes {
    () => {
        crate::chip_core_error!(0x09)
    };
}

#[macro_export]
macro_rules! chip_error_no_memory {
    () => {
        crate::chip_core_error!(0x0b)
    };
}

#[macro_export]
macro_rules! chip_error_no_message_handler {
    () => {
        crate::chip_core_error!(0x0c)
    };
}

#[macro_export]
macro_rules! chip_error_key_not_found {
    () => {
        crate::chip_core_error!(0x10)
    };
}

#[macro_export]
macro_rules! chip_error_duplicate_key_id {
    () => {
        crate::chip_core_error!(0x1a)
    };
}

#[macro_export]
macro_rules! chip_error_unsupported_signature_type {
    () => {
        crate::chip_core_error!(0x17)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_message_length {
    () => {
        crate::chip_core_error!(0x18)
    };
}

#[macro_export]
macro_rules! chip_error_buffer_too_small {
    () => {
        crate::chip_core_error!(0x19)
    };
}

#[macro_export]
macro_rules! chip_error_well_uninitialized {
    () => {
        crate::chip_core_error!(0x1c)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_list_length {
    () => {
        crate::chip_core_error!(0x1f)
    };
}

#[macro_export]
macro_rules! chip_error_end_of_tlv {
    () => {
        crate::chip_core_error!(0x21)
    };
}

// another name
#[macro_export]
macro_rules! chip_end_of_tlv {
    () => {
        crate::chip_core_error!(0x21)
    };
}

#[macro_export]
macro_rules! chip_error_tlv_underrun {
    () => {
        crate::chip_core_error!(0x22)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_tlv_element {
    () => {
        crate::chip_core_error!(0x23)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_tlv_tag {
    () => {
        crate::chip_core_error!(0x24)
    };
}

#[macro_export]
macro_rules! chip_error_unknown_implicit_tlv_tag {
    () => {
        crate::chip_core_error!(0x25)
    };
}

#[macro_export]
macro_rules! chip_error_wrong_tlv_type {
    () => {
        crate::chip_core_error!(0x26)
    };
}

#[macro_export]
macro_rules! chip_error_tlv_container_open {
    () => {
        crate::chip_core_error!(0x27)
    };
}

#[macro_export]
macro_rules! chip_error_unexpected_tlv_element {
    () => {
        crate::chip_core_error!(0x2b)
    };
}

#[macro_export]
macro_rules! chip_error_not_implemented {
    () => {
        crate::chip_core_error!(0x2d)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_argument {
    () => {
        crate::chip_core_error!(0x2f)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_use_of_session_key {
    () => {
        crate::chip_core_error!(0x3b)
    };
}

#[macro_export]
macro_rules! chip_error_not_connected {
    () => {
        crate::chip_core_error!(0x48)
    };
}

#[macro_export]
macro_rules! chip_error_ca_cert_not_found {
    () => {
        crate::chip_core_error!(0x4a)
    };
}

#[macro_export]
macro_rules! chip_error_cert_path_len_constraint_exceeded {
    () => {
        crate::chip_core_error!(0x4b)
    };
}

#[macro_export]
macro_rules! chip_error_cert_path_too_long {
    () => {
        crate::chip_core_error!(0x4c)
    };
}

#[macro_export]
macro_rules! chip_error_cert_usage_not_allowed {
    () => {
        crate::chip_core_error!(0x4d)
    };
}

#[macro_export]
macro_rules! chip_error_unsupported_cert_format {
    () => {
        crate::chip_core_error!(0x50)
    };
}

#[macro_export]
macro_rules! chip_error_cert_not_found {
    () => {
        crate::chip_core_error!(0x53)
    };
}

#[macro_export]
macro_rules! chip_error_cert_not_trusted {
    () => {
        crate::chip_core_error!(0x57)
    };
}

#[macro_export]
macro_rules! chip_error_wrong_cert_dn {
    () => {
        crate::chip_core_error!(0x59)
    };
}

#[macro_export]
macro_rules! chip_error_wrong_node_id {
    () => {
        crate::chip_core_error!(0x5c)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_fabric_index {
    () => {
        crate::chip_core_error!(0x71)
    };
}

#[macro_export]
macro_rules! chip_error_missing_secure_session {
    () => {
        crate::chip_core_error!(0x77)
    };
}

#[macro_export]
macro_rules! chip_error_message_counter_exhausted {
    () => {
        crate::chip_core_error!(0x7d)
    };
}

#[macro_export]
macro_rules! chip_error_fabric_exists {
    () => {
        crate::chip_core_error!(0x7e)
    };
}

#[macro_export]
macro_rules! chip_error_wrong_encryption_type_from_peer {
    () => {
        crate::chip_core_error!(0x80)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_key_id {
    () => {
        crate::chip_core_error!(0x85)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_integer_value {
    () => {
        crate::chip_core_error!(0x8f)
    };
}

#[macro_export]
macro_rules! chip_error_wrong_cert_type {
    () => {
        crate::chip_core_error!(0x9d)
    };
}

#[macro_export]
macro_rules! chip_error_persisted_storage_failed {
    () => {
        crate::chip_core_error!(0x9f)
    };
}

#[macro_export]
macro_rules! chip_error_persisted_storage_value_not_found {
    () => {
        crate::chip_core_error!(0xa0)
    };
}

#[macro_export]
macro_rules! chip_error_version_mismatch {
    () => {
        crate::chip_core_error!(0xa7)
    };
}

#[macro_export]
macro_rules! chip_error_internal {
    () => {
        crate::chip_core_error!(0xac)
    };
}

#[macro_export]
macro_rules! chip_error_end_point_pool_full {
    () => {
        crate::chip_core_error!(0xc1)
    };
}

#[macro_export]
macro_rules! chip_error_inbound_message_too_big {
    () => {
        crate::chip_core_error!(0xc2)
    };
}

#[macro_export]
macro_rules! chip_error_outbound_message_too_big {
    () => {
        crate::chip_core_error!(0xc3)
    };
}

#[macro_export]
macro_rules! chip_error_duplicate_message_received {
    () => {
        crate::chip_core_error!(0xc4)
    };
}

#[macro_export]
macro_rules! chip_error_invalid_public_key {
    () => {
        crate::chip_core_error!(0xc5)
    };
}

#[macro_export]
macro_rules! chip_error_fabric_mismatch_on_ica {
    () => {
        crate::chip_core_error!(0xc6)
    };
}

#[macro_export]
macro_rules! chip_error_not_found {
    () => {
        crate::chip_core_error!(0xd8)
    };
}

/*
#[macro_export]
macro_rules! chip_error_not_found {
    () => {
        chip_core_error!(0xd9)
    };
}
*/

#[cfg(test)]
mod test {
    use super::*;
    use std::*;

    mod new {
        use super::super::*;
        use std::*;

        fn set_up() {}

        #[test]
        fn new_no_error() {
            set_up();
            let s1 = chip_no_error!();
            let s2 = chip_no_error!();

            assert_eq!(true, s1 == s2);
        }

        #[test]
        fn new_one_error() {
            set_up();
            let s1 = chip_error_sending_blocked!();
            let s2 = chip_error_sending_blocked!();

            assert_eq!(true, s1 == s2);
        }

        #[test]
        fn new_crate_error_type() {
            set_up();
            let s1: crate::ChipError = chip_error_sending_blocked!();
            let s2: crate::ChipError = chip_error_sending_blocked!();

            assert_eq!(true, s1 == s2);
        }
    }
}
