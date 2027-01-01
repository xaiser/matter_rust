#![allow(dead_code)]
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
        },
        system::{
            system_packet_buffer::PacketBufferHandle,
        },
        protocols,
    },
    ChipErrorResult, chip_ok,
};

#[cfg(test)]
use std::{
    rc::Rc,
    cell::RefCell,
};

pub trait ExchangeMessageDispatch {
    fn is_encryption_required(&self) -> bool {
        true
    }

    fn send_message(&mut self, session_manager: &mut dyn SessionManagerTrait, session: &SessionHandle, exchange_id: u16,
        is_initiator: bool, reliable_message_context: &mut impl ReliableMessageContext, is_reliable_transmission: bool,
        protocol: protocols::Id, msg_type: u8, message: PacketBufferHandle) -> ChipErrorResult;

    fn is_reliable_transmission_allowed(&self) -> bool {
        true
    }

    fn message_permitted(&self, _protocol: protocols::Id, _the_type: u8) -> bool {
        true
    }
}

#[cfg(test)]
pub use inner::tester::TesterExchangeMessageDispatch;

mod inner {
    use crate::{
        chip::{
            messaging::{
                application_exchange_dispatch::ApplicationExchangeDispatch,
                ephemeral_exchange_dispatch::EphemeralExchangeDispatch,
            },
        },
    };
    use super::*;

    mod regular {
        use super::*;
        use super::super::*;

        macro_rules! call_on_all_variants {
            ($self:expr, $method:ident $(, $args:expr)*) => {
                match $self {
                    ExchangeMessageDispatch::Ephemeral(e) => e.$method($($args),*),
                    ExchangeMessageDispatch::Application(a) => a.$method($($args),*),
                }
            };
        }

        #[derive(Clone)]
        pub enum ExchangeMessageDispatch {
            Ephemeral(EphemeralExchangeDispatch),
            Application(ApplicationExchangeDispatch),
        }

        impl ExchangeMessageDispatch {
            pub const fn new_application_exchange_dispatch() -> Self {
                ExchangeMessageDispatch::Application(ApplicationExchangeDispatch::new())
            }

            pub const fn new_ephemeral_exchange_dispatch() -> Self {
                ExchangeMessageDispatch::Ephemeral(EphemeralExchangeDispatch::new())
            }
        }

        impl super::super::ExchangeMessageDispatch for ExchangeMessageDispatch {
            fn send_message(&mut self, session_manager: &mut dyn SessionManagerTrait, session: &SessionHandle, exchange_id: u16,
                is_initiator: bool, reliable_message_context: &mut impl ReliableMessageContext, is_reliable_transmission: bool,
                protocol: protocols::Id, msg_type: u8, message: PacketBufferHandle) -> ChipErrorResult
            {
                call_on_all_variants!(self, send_message, session_manager, session, exchange_id, is_initiator, 
                    reliable_message_context, is_reliable_transmission, protocol, msg_type, message)
            }
        }
    }

    #[cfg(test)]
    pub mod tester {
        use super::*;
        use super::super::*;

        use super::super::ExchangeMessageDispatch as DispatchTrait;
        use super::regular::ExchangeMessageDispatch as RegularDispatch;

        use std::rc::Rc;
        use std::cell::RefCell;

        pub trait TesterExchangeMessageDispatch {
            fn is_encryption_required(&self) -> bool {
                true
            }

            fn send_message(&mut self, session_manager: &mut dyn SessionManagerTrait, session: &SessionHandle, exchange_id: u16,
                is_initiator: bool, reliable_message_context: &mut dyn ReliableMessageContext, is_reliable_transmission: bool,
                protocol: protocols::Id, msg_type: u8, message: PacketBufferHandle) -> ChipErrorResult;

            fn is_reliable_transmission_allowed(&self) -> bool {
                true
            }

            fn message_permitted(&self, _protocol: protocols::Id, _the_type: u8) -> bool {
                true
            }
        }

        #[derive(Clone)]
        pub enum ExchangeMessageDispatch {
            Regular(RegularDispatch),
            Tester(Rc<RefCell<dyn TesterExchangeMessageDispatch>>),
        }

        impl ExchangeMessageDispatch {
            pub const fn new_application_exchange_dispatch() -> Self {
                ExchangeMessageDispatch::Regular(RegularDispatch::new_application_exchange_dispatch())
            }

            pub const fn new_ephemeral_exchange_dispatch() -> Self {
                ExchangeMessageDispatch::Regular(RegularDispatch::new_ephemeral_exchange_dispatch())
            }

            pub fn new_tester_dispatch(tester: Rc<RefCell<dyn TesterExchangeMessageDispatch>>) -> Self {
                ExchangeMessageDispatch::Tester(tester)
            }
        }

        impl DispatchTrait for ExchangeMessageDispatch {
            fn send_message(&mut self, session_manager: &mut dyn SessionManagerTrait, session: &SessionHandle, exchange_id: u16,
                is_initiator: bool, reliable_message_context: &mut impl ReliableMessageContext, is_reliable_transmission: bool,
                protocol: protocols::Id, msg_type: u8, message: PacketBufferHandle) -> ChipErrorResult
            {
                match self {
                    ExchangeMessageDispatch::Regular(r) => {
                        r.send_message(session_manager, session, exchange_id, is_initiator, reliable_message_context,
                            is_reliable_transmission, protocol, msg_type, message)
                    },
                    ExchangeMessageDispatch::Tester(t) => {
                        t.borrow_mut().send_message(session_manager, session, exchange_id, is_initiator, reliable_message_context,
                            is_reliable_transmission, protocol, msg_type, message)
                    }
                }
            }
        }
    }

    #[cfg(not(test))]
    pub use regular::ExchangeMessageDispatch as ExchangeMessageDispatch;

    #[cfg(test)]
    pub use {tester::ExchangeMessageDispatch as ExchangeMessageDispatch, tester::TesterExchangeMessageDispatch};
}


#[derive(Clone)]
pub struct ExchangeMessageDispatchHandle {
    dispatch: inner::ExchangeMessageDispatch,
}

impl ExchangeMessageDispatchHandle {
    pub const fn new_application_exchange_dispatch() -> Self {
        Self {
            dispatch: inner::ExchangeMessageDispatch::new_application_exchange_dispatch(),
        }
    }

    pub const fn new_ephemeral_exchange_dispatch() -> Self {
        Self {
            dispatch: inner::ExchangeMessageDispatch::new_ephemeral_exchange_dispatch(),
        }
    }

    #[cfg(test)]
    pub fn new_tester_dispatch(tester: Rc<RefCell<dyn TesterExchangeMessageDispatch>>) -> Self {
        Self {
            dispatch: inner::ExchangeMessageDispatch::new_tester_dispatch(tester),
        }
    }
}

impl ExchangeMessageDispatch for ExchangeMessageDispatchHandle {
    fn send_message(&mut self, session_manager: &mut dyn SessionManagerTrait, session: &SessionHandle, exchange_id: u16,
        is_initiator: bool, reliable_message_context: &mut impl ReliableMessageContext, is_reliable_transmission: bool,
        protocol: protocols::Id, msg_type: u8, message: PacketBufferHandle) -> ChipErrorResult
    {
        self.dispatch.send_message(session_manager, session, exchange_id, is_initiator, reliable_message_context, is_reliable_transmission,
            protocol, msg_type, message)
    }
}
