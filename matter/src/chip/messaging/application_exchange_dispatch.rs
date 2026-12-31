use crate::{
    chip::{
        transport::{
            session_mgr::{
                SessionManagerTrait,
            },
            session::{
                SessionHandle,
            },
        },
        messaging::{
            reliable_message_context::ReliableMessageContext,
            exchange_message_dispatch::ExchangeMessageDispatch,
        },
        system::{
            system_packet_buffer::PacketBufferHandle,
        },
        protocols,
    },
    ChipErrorResult, chip_ok,
};

#[derive(Clone, Copy)]
pub struct ApplicationExchangeDispatch;

impl ApplicationExchangeDispatch {
    pub const fn new() -> Self {
        Self
    }
}

impl ExchangeMessageDispatch for ApplicationExchangeDispatch {
    fn send_message(&mut self, _session_manager: &mut dyn SessionManagerTrait, _session: &SessionHandle, _exchange_id: u16,
        _is_initiator: bool, _reliable_message_context: &mut impl ReliableMessageContext, _is_reliable_transmission: bool,
        _protocol: protocols::Id, _msg_type: u8, _message: PacketBufferHandle) -> ChipErrorResult
    {
        chip_ok!()
    }
}
