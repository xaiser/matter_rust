use crate::{
    chip::{
        system::{
            system_packet_buffer::PacketBufferHandle,
            //system_layer::TimerCallbackContext,
            system_clock::{
                Timeout,
            },
        },
        protocols::{
            self, protocols::MessageTypeTrait,
        },
        messaging::{
            exchange_mgr::ExchangeManager,
            exchange_delegate::ExchangeDelegate,
            /*
            exchange_message_dispatch::{
                ExchangeMessageDispatchHandle,
                ExchangeMessageDispatch,
            },
            reliable_message_mgr::SharedReliableMessageMgr,
            */
            reliable_message_context::{ReliableMessageContext, MessageFlags as Flags},
            flags::{SendMessageFlags as SendFlags, MessageFlags as MessagingFlags},
        },
        transport::{
            raw::{
                message_header::{PacketHeader, PayloadHeader},
            },
            session::{
                SessionHandle, SessionHangOp
            },
            session_delegate::{
                SessionDelegateTrait, NewSessionHandlingPolicy
            },
        },
    },
    ChipErrorResult,

    chip_internal_log,
    chip_internal_log_impl,
    chip_log_error,
};

use core::str::FromStr;
use core::ptr::NonNull;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AccessError {
    Invalid,
    Deny,
}

pub trait Access {
    fn with<R>(&self, f: impl FnMut(&exchange_context::ExchangeContext) -> R) -> Result<R, AccessError>;
    fn with_mut<R>(&mut self, f: impl FnMut(&mut exchange_context::ExchangeContext) -> R) -> Result<R, AccessError>;
}

pub trait ExchangeContextTrait {
    fn is_encryption_required(&self) -> bool;

    fn is_group_exchange_context(&self) -> bool;

    fn get_exchange_id(&self) -> u16;

    fn is_initiator(&self) -> bool;

    fn is_response_expected(&self) -> bool;

    fn use_suggested_response_timeout(&mut self, application_processing_timeout: Timeout);

    fn set_response_timeout(&mut self, timeout: Timeout);

    fn send_message_id_type(&mut self, protocol_id: protocols::Id, msg_type: u8, msg_payload: PacketBufferHandle,
            send_flags: &SendFlags) -> ChipErrorResult;

    fn send_message<MsgType: MessageTypeTrait>(&mut self, msg_type: MsgType, msg_payload: PacketBufferHandle,
        send_flags: &SendFlags) -> ChipErrorResult 
        where
            u8: From<MsgType>
    {
        self.send_message_id_type(<MsgType as MessageTypeTrait>::PROTOCOL_ID, msg_type.into()
                , msg_payload, send_flags)
    }

    fn will_send_message(&mut self);

    fn get_delegaet(&mut self) -> Option<&mut ExchangeDelegate>;

    //fn set_delegaet(&mut self, delegate: Option<NonNull<dyn ExchangeDelegate + 'a>>);
    fn set_delegaet(&mut self, delegate: Option<ExchangeDelegate>);

    fn get_exchange_mgr(&self) -> Option<NonNull<ExchangeManager>>;

    fn get_session_handle(&self) -> SessionHandle;

    fn has_session_handle(&self) -> bool;

    fn is_send_expected(&self) -> bool;

    fn has_received_at_least_one_message(&self) -> bool;

    fn dump_to_log(&self);

    fn get_reliable_message_context(&self) -> *const impl ReliableMessageContext;

    fn notify_response_timeout(&mut self, close_if_needed: bool);

    fn close(&mut self);

    fn abort(&mut self);

    fn match_exchange(&self, session: &SessionHandle, packet_header: &PacketHeader, payload_header: &PayloadHeader) -> bool;

    fn handle_message(&mut self, message_counter: u32, payload_header: &PayloadHeader, msg_flags: MessagingFlags, 
        msg_buf: PacketBufferHandle) -> ChipErrorResult;

    fn abort_all_other_communication_on_fabric(&mut self);
}

pub struct ExchangeContextSessionDelegate {
    m_ec: shared::WeakExchangeContextHandle,
}

impl ExchangeContextSessionDelegate {
    pub(super) fn new_with(weak_ec: shared::WeakSharedExchangeContext) -> Self 
    {
        Self {
            m_ec: shared::WeakExchangeContextHandle::new_with(weak_ec)
        }
    }

    /*
    pub(super) fn new_with_hanele(weak_ec: shared::WeakExchangeContextHandle) -> Self 
    {
        Self {
            m_ec: weak_ec,
        }
    }
    */
}

impl SessionDelegateTrait for ExchangeContextSessionDelegate {
    fn get_new_session_handling_policy(&self) -> NewSessionHandlingPolicy {
        NewSessionHandlingPolicy::KstayAtOldSession
    }

    fn on_session_released(&self) {
        use exchange_context::ExchangeContext;

        if self.m_ec.with(|ec: &ExchangeContext| {
            ec.should_ignore_session_release()
        }).is_ok_and(|b| b) {
            return;
        }

        let handle = self.m_ec.get_handle();
        if handle.is_err() {
            return;
        }
        let mut handle = handle.unwrap();

        if handle.with_mut(|ec: &mut ExchangeContext| {
            if ec.base().m_flags.intersects(Flags::KflagClosed) {
                let exchange_mgr = {
                    if let Some(mut mgr_ptr) = ec.get_exchange_mgr() {
                        unsafe { mgr_ptr.as_mut() }
                    } else {
                        chip_log_error!(ExchangeManager, "no ec manager");
                        return false;
                    }
                };

                // Exchange is already being closed. It may occur when closing an exchange after sending
                // RemoveFabric response which triggers removal of all sessions for the given fabric.
                let reliable_mgr = unsafe {
                    exchange_mgr.get_reliable_message_mgr().as_mut()
                };
                reliable_mgr.clear_retrans_table(ec);

                return true;
            } else {
                return false;
            }
        }).is_ok_and(|b| b) {
            return;
        }

        let _ = handle.with_mut(|ec: &mut ExchangeContext| {
            //
            // If a send is not expected (either because we're waiting for a response OR
            // we're in the middle of processing a OnMessageReceived call), we can go ahead
            // and notify our delegate and abort the exchange since we still own the ref.
            //
            if !ec.is_send_expected() {
                if ec.is_response_expected() {
                    // If we're waiting on a response, we now know it's never going to show up
                    // and we should notify our delegate accordingly.
                    ec.cancel_response_timer();
                    // We want to Abort, not just Close, so that RMP bits are cleared, so
                    // don't let NotifyResponseTimeout close us.
                    ec.notify_response_timeout(false);
                }

                ec.abort();
            } else {
                ec.do_close(true);
            }
        });
    }

    fn on_session_hang(&self) -> Option<SessionHangOp> {
        None
    }
}


pub mod shared {
    use super::{
        Access,
        AccessError,
        exchange_context::{ExchangeContext, ExchangeSessionHolder},
    };
    use crate::{
        chip::{
            chip_lib::{
                core::reference_counted::rc::{DefaultAlloactor, Rc, Weak},
            },
            messaging::{
                exchange_mgr::ExchangeManager,
                exchange_delegate::ExchangeDelegate,
            },
            transport::{
                session::{
                    SessionHandle,
                },
            },
        },
        /*
        chip_internal_log,
        chip_internal_log_impl,
        chip_log_error,
        */
    };

    //use core::str::FromStr;
    use core::cell::RefCell;
    use core::ptr::NonNull;

    const ALLOACTOR_CAP: usize = crate::chip::chip_lib::core::chip_config::CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS;
    pub type Alloactor = DefaultAlloactor<RefCell<ExchangeContext>, ALLOACTOR_CAP>;
    pub type SharedExchangeContext = Rc<RefCell<ExchangeContext>, Alloactor>;
    pub type WeakSharedExchangeContext = Weak<RefCell<ExchangeContext>, Alloactor>;

    pub fn try_new_shared(ec: ExchangeContext, allocator: * mut Alloactor) -> Result<SharedExchangeContext, ()> 
    {
        SharedExchangeContext::try_new_in(RefCell::new(ec), allocator)
    }

    pub fn try_new_with(allocator: * mut Alloactor, em: Option<NonNull<ExchangeManager>>, exchange_id: u16, session: SessionHandle, initiator: bool,
        delegate: Option<ExchangeDelegate>, is_ephemeral_exchange: bool) -> Result<SharedExchangeContext, ()>

    {
        let ec = ExchangeContext::new_with(em, exchange_id, session.clone(), initiator, delegate, is_ephemeral_exchange);
        let sec = try_new_shared(ec, allocator)?;

        let holder = ExchangeSessionHolder::new_with(&sec);

        // We cannot grab here as we will move the holder later, keep this commented out code to
        // explain the difference between this implement and the original code.
        //holder.grab(session).map_err(|_| ())?;

        if let Ok(mut ec) = sec.try_borrow_mut() {
            ec.set_session(holder);
            ec.grab(session).map_err(|_| ())?;
        } else {
            return Err(());
        }

        Ok(sec)
    }

    pub fn new_exchange_context_alloactor() -> Alloactor 
    {
        Alloactor::new()
    }

    pub struct WeakExchangeContextHandle {
        ec: WeakSharedExchangeContext,
    }

    impl WeakExchangeContextHandle 
    {
        pub(super) fn new_with(ec: WeakSharedExchangeContext) -> Self {
            Self {
                ec,
            }
        }

        pub fn get_handle(&self) -> Result<ExchangeContextHandle, AccessError> {
            if let Some(shared_handle) = self.ec.upgrade() {
                Ok(ExchangeContextHandle::new(shared_handle.clone()))
            } else {
                return Err(AccessError::Invalid);
            }
        }
    }

    impl Access for WeakExchangeContextHandle {
        fn with<R>(&self, mut f: impl FnMut(&ExchangeContext) -> R) -> Result<R, AccessError> {
            if let Some(shared_handle) = self.ec.upgrade() {
                if let Ok(handle) = shared_handle.try_borrow() {
                    return Ok(f(&(*handle)));
                } else {
                    return Err(AccessError::Deny);
                }
            } else {
                return Err(AccessError::Invalid);
            }
        }

        fn with_mut<R>(&mut self, mut f: impl FnMut(&mut ExchangeContext) -> R) -> Result<R, AccessError> {
            if let Some(shared_handle) = self.ec.upgrade() {
                if let Ok(mut handle) = shared_handle.try_borrow_mut() {
                    return Ok(f(&mut (*handle)));
                } else {
                    return Err(AccessError::Deny);
                }
            } else {
                return Err(AccessError::Invalid);
            }
        }
    }

    pub struct ExchangeContextHandle {
        ec: SharedExchangeContext,
    }

    impl ExchangeContextHandle {
        pub fn new(ec: SharedExchangeContext) -> ExchangeContextHandle {
            Self {
                ec,
            }
        }

        pub fn ptr_eq(a: &Self, b: &Self) -> bool {
            SharedExchangeContext::ptr_eq(&a.ec, &b.ec)
        }

        pub fn value_ptr_eq(a: &Self, b: *const ExchangeContext) -> bool {
            if let Ok(this) = a.ec.try_borrow() {
                core::ptr::eq(&(*this), b)
            } else {
                false
            }
        }

        pub fn weak(&self) -> WeakExchangeContextHandle {
            WeakExchangeContextHandle::new_with(SharedExchangeContext::downgrade(&self.ec))
        }

        #[cfg(test)]
        pub fn inner(&self) -> &SharedExchangeContext {
            &self.ec
        }
    }

    impl Clone for ExchangeContextHandle {
        fn clone(&self) -> Self {
            Self {
                ec: self.ec.clone(),
            }
        }
    }

    impl Access for ExchangeContextHandle {
        fn with<R>(&self, mut f: impl FnMut(&ExchangeContext) -> R) -> Result<R, AccessError> {
            if let Ok(handle) = self.ec.try_borrow() {
                return Ok(f(&(*handle)));
            } else {
                return Err(AccessError::Deny);
            }
        }

        fn with_mut<R>(&mut self, mut f: impl FnMut(&mut ExchangeContext) -> R) -> Result<R, AccessError> {
            if let Ok(mut handle) = self.ec.try_borrow_mut() {
                return Ok(f(&mut (*handle)));
            } else {
                return Err(AccessError::Deny);
            }
        }
    }

    pub fn try_new_handle_with(alloactor: * mut Alloactor, em: Option<NonNull<ExchangeManager>>, exchange_id: u16, 
        session: SessionHandle, initiator: bool,
        delegate: Option<ExchangeDelegate>, is_ephemeral_exchange: bool) -> Result<ExchangeContextHandle, ()>
    {
        Ok(ExchangeContextHandle {
            ec: try_new_with(alloactor, em, exchange_id, session, initiator, delegate, is_ephemeral_exchange)?
        })
    }
}

pub mod exchange_context {
    use super::{
        ExchangeContextTrait, ExchangeContextSessionDelegate,
        shared::{
            SharedExchangeContext
        }
    };
    use crate::{
        chip::{
            chip_lib::{
                support::{
                    logging::text_only_logging::{
                        chip_log_value_exchange_id, chip_log_value_protocol_id,
                        chip_log_value_exchange,
                    },
                },
            },
            protocols,
            system::{
                system_packet_buffer::PacketBufferHandle,
                system_layer::TimerCallbackContext,
                //LayerImpl,
                system_clock::{
                    Timeout,
                },
            },
            messaging::{
                exchange_mgr::ExchangeManager,
                exchange_delegate::{
                    ExchangeDelegate,
                    ExchangeDelegateTrait,
                },
                exchange_message_dispatch::{
                    ExchangeMessageDispatchHandle,
                    ExchangeMessageDispatch,
                },
                reliable_message_mgr::SharedReliableMessageMgr,
                reliable_message_context::{ReliableMessageContext, BaseReliableMessageContext, MessageFlags as Flags},
                flags::{SendMessageFlags as SendFlags, MessageFlags as MessagingFlags},
            },
            transport::{
                raw::{
                    message_header::{PacketHeader, PayloadHeader},
                },
                session::{
                    SessionHolder, SessionHandle,
                    Session, SessionAccess, AccessError, Variant, SessionBase,
                },
                secure_session::SecureSession,
                session_delegate::{
                    SessionDelegate
                },
            },
            platform::assert_chip_stack_locked_by_current_thread,
        },
        ChipErrorResult, chip_ok,
        //chip_error_invalid_argument,
        chip_error_internal,
        chip_error_incorrect_state,
        chip_error_missing_secure_session,
        chip_core_error, chip_sdk_error,
        verify_or_die,
        verify_or_return_value,
        verify_or_return_error,
        system_stats_increment,
        system_stats_decrement,

        chip_internal_log,
        chip_internal_log_impl,
        chip_log_error,
    };

    #[cfg(feature="chip_exchange_context_detail_logging")]
    use crate::chip_log_detail;

    use core::str::FromStr;
    use core::ptr::NonNull;
    //use core::cell::{Ref, RefMut};

    //use bitflags::Flags as BitFlags;

    fn default_on_message_received(ec: &ExchangeContext, protocol_id: protocols::Id, msg_type: u8, message_counter: u32,
        _payload: PacketBufferHandle)
    {
        chip_log_error!(ExchangeManager, 
            "Dropping unexpected message of type {} with protocol Id {} and MessageCounter: {} on exchange {}",
            msg_type, chip_log_value_protocol_id(&protocol_id), message_counter, chip_log_value_exchange(ec));
    }

    pub struct ExchangeSessionHolder {
        pub session_holder: SessionHolder,
    }

    impl ExchangeSessionHolder {
        pub const fn new() -> Self {
            Self {
                session_holder: SessionHolder::new(),
            }
        }

        pub fn new_with(shared_ec: &SharedExchangeContext) -> Self 
        {
            Self {
                session_holder: SessionHolder::new_with_delegate(
                                    SessionDelegate::new_exchange_context(
                                            ExchangeContextSessionDelegate::new_with(SharedExchangeContext::downgrade(shared_ec))
                                    )
                                ),
            }
        }

        pub fn contains(&self, session: &SessionHandle) -> bool {
            self.session_holder.contains(session)
        }

        pub fn is_some(&self) -> bool {
            self.session_holder.is_some()
        }

        pub fn grab(&mut self, session: SessionHandle) -> Result<(), SessionHandle> {
            self.session_holder.grab(session)
        }

        fn grab_expired_session(&mut self, session: SessionHandle) {
            verify_or_die!(session.with(|ss: &SecureSession| ss.is_pending_eviction()).is_ok_and(|b| b));
            self.session_holder.grab_unchecked(session);
        }

        fn get(&self) -> Option<SessionHandle> {
            self.session_holder.get()
        }
    }

    impl SessionAccess for ExchangeSessionHolder {
        fn with<ST: Variant, R>(&self, f: impl FnMut(&ST) -> R) -> Result<R, AccessError>
        {
            self.session_holder.with(f)
        }

        fn with_mut<ST: Variant, R>(&mut self, f: impl FnMut(&mut ST) -> R) -> Result<R, AccessError>
        {
            self.session_holder.with_mut(f)
        }
    }

    pub fn handle_response_timeout(_system_layer: *mut u8, app_state: TimerCallbackContext) {
        let ptr: *mut ExchangeContext = app_state.cast();

        unsafe {
            if let Some(ec) = ptr.as_mut() {
                ec.notify_response_timeout(true);
            }
        }
    }

    pub struct ExchangeContext {
        m_response_timeout: Timeout,
        m_delegate: Option<ExchangeDelegate>,
        m_exchange_mgr: Option<NonNull<ExchangeManager>>,
        m_dispatch: ExchangeMessageDispatchHandle,
        m_session: ExchangeSessionHolder,
        m_exchange_id: u16,
        m_reliable_message_context: BaseReliableMessageContext,
    }

    impl Drop for ExchangeContext {
        fn drop(&mut self) {
            //
            // Ensure that DoClose has been called by the time we get here. If not, we have a leak somewhere.
            //
            verify_or_die!(self.base().m_flags.intersects(Flags::KflagClosed));

            // Ideally, in this scenario, the retransmit table should
            // be clear of any outstanding messages for this context and
            // the boolean parameter passed to DoClose() should not matter.
            self.do_close(false);
            self.m_exchange_mgr = None;

            #[cfg(feature="chip_exchange_context_detail_logging")]
            {
                chip_log_detail!(ExchangeManager, "ec-- id: {}", chip_log_value_exchange(self));
            }

            system_stats_decrement!(crate::chip::system::system_stats::Stats::KexchangeMgrNumContext);
        }
    }

    impl ExchangeContext {
        pub const fn new() -> Self {
            Self {
                m_response_timeout: Timeout::from_secs(0),
                m_delegate: None,
                m_exchange_mgr: None,
                m_dispatch: ExchangeMessageDispatchHandle::new_application_exchange_dispatch(),
                m_session: ExchangeSessionHolder::new(),
                m_exchange_id: 0,
                m_reliable_message_context: BaseReliableMessageContext::new(),
            }
        }

        pub fn new_with(em: Option<NonNull<ExchangeManager>>, exchange_id: u16, session: SessionHandle, initiator: bool,
            delegate: Option<ExchangeDelegate>, is_ephemeral_exchange: bool) -> Self
        {
            let mut ec = Self::new();

            ec.m_dispatch = Self::get_message_dispatch(is_ephemeral_exchange, delegate.as_ref());
            // MUST not register the pointer here as we will move ec later
            //ec.m_session = ExchangeSessionHolder::new_with(ptr::addr_of_mut!(ec) as _);

            ec.m_exchange_mgr = em;
            ec.m_exchange_id = exchange_id;

            let is_allow_mrp = session.with(|s: &Session| s.allows_mrp()).is_ok_and(|b| b);

            /*
            if ec.m_session.session_holder.grab(session).is_err() {
                panic!("cannot grab session in exchange context");
            }
            */

            ec.base_mut().m_flags.insert(Flags::KflagInitiator);
            ec.base_mut().m_flags.set(Flags::KflagEphemeralExchange, is_ephemeral_exchange);
            ec.m_delegate = delegate;

            //
            // If we're an initiator and we just created this exchange, we obviously did so to send a message. Let's go ahead and
            // set the flag on this to correctly mark it as so.
            //
            // This only applies to non-ephemeral exchanges. Ephemeral exchanges do not have an intention of sending out a message
            // since they're created expressly for the purposes of sending out a standalone ACK when the message could not be handled
            // through normal means.
            //
            if initiator && !is_ephemeral_exchange {
                ec.will_send_message();
            }

            ec.set_ack_pending(false);

            // Try to use MRP by default, if it is allowed.
            ec.set_auto_request_ack(is_allow_mrp);

            #[cfg(feature="chip_exchange_context_detail_logging")]
            {
                chip_log_detail!(ExchangeManager, "ec++ id: {}", chip_log_value_exchange(&ec));
            }

            system_stats_increment!(crate::chip::system::system_stats::Stats::KexchangeMgrNumContext);

            ec
        }

        pub fn set_session(&mut self, holder: ExchangeSessionHolder) {
            self.m_session = holder;
        }

        pub fn grab(&mut self, session: SessionHandle) -> Result<(), SessionHandle> {
            self.m_session.grab(session)
        }

        #[inline]
        fn set_ignore_session_release(&mut self, should_ignore: bool) {
            self.base_mut().m_flags.set(Flags::KflagIgnoreSessionRelease, should_ignore);
        }

        #[inline]
        pub(super) fn should_ignore_session_release(&self) -> bool {
            self.base().m_flags.intersects(Flags::KflagIgnoreSessionRelease)
        }

        #[inline]
        fn set_has_received_at_least_one_message(&mut self, has_received_message: bool) {
            self.base_mut().m_flags.set(Flags::KflagReceivedAtLeastOneMessage, has_received_message);
        }

        /*
         *  Track whether we are now expecting a response to a message sent via this exchange (because that
         *  message had the kExpectResponse flag set in its sendFlags).
         */
        fn set_response_expected(&mut self, response_expected: bool) {
            self.base_mut().m_flags.set(Flags::KflagResponseExpected, response_expected);
            self.set_waiting_for_response_or_ack(response_expected);
        }

        pub(super) fn get_message_dispatch(is_ephemeral_exchange: bool, delegate: Option<&ExchangeDelegate>) -> ExchangeMessageDispatchHandle {
            if is_ephemeral_exchange {
                return ExchangeMessageDispatchHandle::new_ephemeral_exchange_dispatch();
            }

            /*
            if let Some(ptr) = delegate {
                unsafe {
                    return ptr.as_ref().get_message_dispatch();
                }
            }
            */
            if let Some(d) = delegate.as_ref() {
                return d.get_message_dispatch();
            }

            ExchangeMessageDispatchHandle::new_application_exchange_dispatch()
        }

        pub(super) fn do_close(&mut self, clear_retrans_table: bool) {
            if self.base().m_flags.intersects(Flags::KflagClosed) {
                return;
            }

            self.base_mut().m_flags.insert(Flags::KflagClosed);

            // Clear protocol callbacks
            /*
            if let Some(mut delegate) = self.m_delegate.take() {
                unsafe {
                    delegate.as_mut().on_exchange_closing(self);
                }
            }
            */
            if let Some(mut d) = self.m_delegate.take() {
                d.on_exchange_closing(self as _);
            }

            // Closure of an exchange context is based on ref counting. The Protocol, when it calls DoClose(), indicates that
            // it is done with the exchange context and the message layer sets all callbacks to NULL and does not send anything
            // received on the exchange context up to higher layers.  At this point, the message layer needs to handle the
            // remaining work to be done on that exchange, (e.g. send all pending acks) before truly cleaning it up.
            let _ = self.flush_acks();

            if clear_retrans_table {
                if let Some(mgr) = self.m_exchange_mgr {
                    let rm_mgr = unsafe {
                        mgr.as_ref().get_reliable_message_mgr().as_mut()
                    };
                    rm_mgr.clear_retrans_table(self);
                } else {
                    chip_log_error!(ExchangeManager, "cannot get mgr in clear retrans table");
                }
            }

            if self.is_response_expected() {
                // Cancel the response timer.
                self.cancel_response_timer();
            }
        }

        fn start_response_timer(&self) -> ChipErrorResult {
            unsafe {
                if let Some(exchange_mgr) = self.m_exchange_mgr &&
                    let Some(session_mgr) = exchange_mgr.as_ref().get_session_manager() &&
                        let Some(system) = session_mgr.system_layer()
                {
                    system.start_timer(self.m_response_timeout, handle_response_timeout, self as *const Self as TimerCallbackContext);
                    return chip_ok!();
                } else {
                    chip_log_error!(ExchangeManager, "cannot get system layer in start timer");
                    return Err(chip_error_internal!());
                }
            }
        }

        pub(super) fn cancel_response_timer(&self) {
            unsafe {
                if let Some(exchange_mgr) = self.m_exchange_mgr &&
                    let Some(session_mgr) = exchange_mgr.as_ref().get_session_manager() &&
                        let Some(system) = session_mgr.system_layer()
                {
                    system.cancel_timer(handle_response_timeout, self as *const Self as TimerCallbackContext);
                } else {
                    chip_log_error!(ExchangeManager, "cannot get system layer in cancel timer");
                    return;
                }
            }
        }

        fn message_handled(&mut self) {
            if self.base().m_flags.intersects(Flags::KflagClosed) || self.is_response_expected() || self.is_send_expected() {
                return;
            }

            self.close();
        }

        fn send_message_id_type_dispatch<D: ExchangeMessageDispatch>(&mut self, dispatch: &mut D, protocol_id: protocols::Id, msg_type: u8, msg_payload: PacketBufferHandle,
            send_flags: &SendFlags) -> ChipErrorResult
        {
            // This is the first point all outgoing messages funnel through.  Ensure
            // that our message sends are all synchronized correctly.
            assert_chip_stack_locked_by_current_thread();

            let is_standalone_ack = 
                (protocol_id == protocols::secure_channel::ID) && msg_type == u8::from(protocols::secure_channel::MsgType::StandaloneAck);

            let exchange_mgr = {
                if let Some(mut mgr_ptr) = self.m_exchange_mgr {
                    unsafe { mgr_ptr.as_mut() }
                } else {
                    return Err(chip_error_internal!());
                }
            };

            verify_or_return_error!(self.m_session.session_holder.is_some(), Err(chip_error_internal!()));

            // should increase ref count
            
            // If session requires MRP, NoAutoRequestAck send flag is not specified and is not a group exchange context, request reliable
            // transmission.
            let reliable_transmission_requested = 
                self.m_session.with(|s: &Session| s.allows_mrp()).is_ok_and(|b| b) && !send_flags.intersects(SendFlags::KnoAutoRequestAck) && !self.is_group_exchange_context();

            let current_message_expect_response = {
                // If a response message is expected...
                if send_flags.intersects(SendFlags::KexpectResponse) && !self.is_group_exchange_context() {
                    // Only one 'response expected' message can be outstanding at a time.
                    if self.is_response_expected() {
                        // TODO: add a test for this case.
                        return Err(chip_error_incorrect_state!());
                    }

                    self.set_response_expected(true);

                    // Arm the response timer if a timeout has been specified.
                    if self.m_response_timeout > Timeout::ZERO {
                        self.start_response_timer().inspect_err(|_| self.set_response_expected(false) )?;

                        true
                    } else { false }
                } else { false }
            };

            {
                // ExchangeContext for group are supposed to always be Initiator
                if self.is_group_exchange_context() && !self.is_initiator() {
                    return Err(chip_error_internal!());
                }

                //
                // It is possible that we might have evicted a session as a side-effect of processing an inbound message on this exchange.
                // We cannot proceed any further sending a message since we don't have an attached session, so let's error out.
                //
                // This should not happen to well-behaved logic attempting to sending messages on exchanges, so let's print out a warning
                // to ensure it alerts someone to fixing their logic...
                //
                // Why we need to check this again?
                if !self.m_session.session_holder.is_some() {
                    chip_log_error!(ExchangeManager, "WARNING: We shouldn't be sending a message on an exchange that has no attached session...");
                    return Err(chip_error_missing_secure_session!());
                }

                let mut session = self.get_session_handle();
                let session_mgr = exchange_mgr.get_session_manager().ok_or(chip_error_internal!())?;

                match dispatch.send_message(session_mgr, &session, self.m_exchange_id, self.is_initiator(),
                    self, reliable_transmission_requested, protocol_id, msg_type, msg_payload)
                {
                    Ok(()) => {
                        // Standalone acks are not application-level message sends.
                        if !is_standalone_ack {
                            //
                            // Once we've sent the message successfully, we can clear out the WillSendMessage flag.
                            //
                            self.base_mut().m_flags.remove(Flags::KflagWillSendMessage);
                            self.message_handled();
                        }
                    },
                    Err(e) => {
                        // We should only cancel the response timer if the ExchangeContext fails to send the message that expects a
                        // response.
                        if current_message_expect_response {
                            self.cancel_response_timer();
                            self.set_response_expected(false);
                        }
                        // If we can't even send a message (send failed with a non-transient
                        // error), mark the session as defunct, just like we would if we
                        // thought we sent the message and never got a response.
                        let _ = session.with_mut(|s: &mut SecureSession| {
                            if s.is_case_session() {
                                s.mark_as_defunct();
                            }
                        });

                        return Err(e);
                    },
                }
            }

            chip_ok!()
        }

    }

    impl ExchangeContextTrait for ExchangeContext {
        fn is_encryption_required(&self) -> bool {
            self.m_dispatch.is_encryption_required()
        }

        fn is_group_exchange_context(&self) -> bool {
            self.m_session.with(|s: &Session| s.is_group_session()).is_ok_and(|b| b)
        }

        fn get_exchange_id(&self) -> u16 {
            self.m_exchange_id
        }

        fn is_initiator(&self) -> bool {
            self.base().m_flags.intersects(Flags::KflagInitiator)
        }

        fn is_response_expected(&self) -> bool {
            self.base().m_flags.intersects(Flags::KflagResponseExpected)
        }

        // Applies a suggested response timeout value based on the session type and the given upper layer processing time for
        // the next message to the exchange. The exchange context must have a valid session when calling this function.
        //
        // This function is an equivalent of SetResponseTimeout(mSession->ComputeRoundTripTimeout(applicationProcessingTimeout))
        fn use_suggested_response_timeout(&mut self, application_processing_timeout: Timeout) {
            let _ = self.m_session.with(|s: &Session| 
                s.compute_round_trip_timeout(application_processing_timeout, !self.has_received_at_least_one_message())).
                and_then(|timeout| {
                    self.set_response_timeout(timeout);
                    chip_ok!()
                });
        }

        // Set the response timeout for the exchange context, regardless of the underlying session type. Using
        // UseSuggestedResponseTimeout to set a timeout based on the type of the session and the application processing time instead of
        // using this function is recommended.
        //
        // If a timeout of 0 is provided, it implies no response is expected. Consequently, ExchangeDelegate::OnResponseTimeout will not
        // be called.
        //
        fn set_response_timeout(&mut self, timeout: Timeout) {
            self.m_response_timeout = timeout;
        }

        /*
         *  Send a CHIP message on this exchange.
         *
         *  If SendMessage returns success and the message was not expecting a
         *  response, the exchange will close itself before returning, unless the
         *  message being sent is a standalone ack.  If SendMessage returns failure,
         *  the caller is responsible for deciding what to do (e.g. closing the
         *  exchange, trying to re-establish a secure session, etc).
         */
        fn send_message_id_type(&mut self, protocol_id: protocols::Id, msg_type: u8, msg_payload: PacketBufferHandle,
            send_flags: &SendFlags) -> ChipErrorResult
        {
            let mut dispatch = self.m_dispatch.clone();

            self.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, msg_payload, send_flags)
        }

        fn will_send_message(&mut self) {
            self.base_mut().m_flags.insert(Flags::KflagWillSendMessage);
        }

        fn get_delegaet(&mut self) -> Option<&mut ExchangeDelegate> {
            self.m_delegate.as_mut()
        }

        //fn set_delegaet(&mut self, delegate: Option<NonNull<dyn ExchangeDelegate + 'a>>) {
        fn set_delegaet(&mut self, delegate: Option<ExchangeDelegate>) {
            self.m_delegate = delegate;
        }

        fn get_exchange_mgr(&self) -> Option<NonNull<ExchangeManager>> {
            self.m_exchange_mgr
        }

        fn get_session_handle(&self) -> SessionHandle {
            if let Some(session) = self.m_session.session_holder.get() {
                session
            } else {
                panic!("cannot get session handle");
            }
        }

        fn has_session_handle(&self) -> bool {
            self.m_session.session_holder.is_some()
        }

        fn is_send_expected(&self) -> bool {
            self.base().m_flags.intersects(Flags::KflagWillSendMessage)
        }

        fn has_received_at_least_one_message(&self) -> bool {
            self.base().m_flags.intersects(Flags::KflagReceivedAtLeastOneMessage)
        }

        fn dump_to_log(&self) {
            /*
            chip_log_error!(ExchangeManager, "ExchangeContext: {} delegate={}", chip_log_value_exchange_id(self.get_exchange_id(),
            self.is_initiator()), chip_log_option_non_null(self.m_delegate.as_ref().map(|d| NonNull::from_ref(d))));
            */
            chip_log_error!(ExchangeManager, "ExchangeContext: {} ", chip_log_value_exchange_id(self.get_exchange_id(),
            self.is_initiator()));
            if let Some(d) = self.m_delegate.as_ref() {
                chip_log_error!(ExchangeManager, "delegate: {} ", d.dump_to_log());
            } else {
                chip_log_error!(ExchangeManager, "delegate: None");
            }
        }

        fn get_reliable_message_context(&self) -> *const impl ReliableMessageContext {
            self as _
        }

        /*
        fn notify_response_timeout(&mut self, _close_if_needed: bool) {
        }
        */
        fn notify_response_timeout(&mut self, close_if_needed: bool) {
            // Grab the value of WaitingForResponseOrAck() before we mess with our state.
            let got_mrp_ack = !self.waiting_for_response_or_ack();

            self.set_response_expected(false);

            // Hold a ref to ourselves so we can make calls into our delegate that might
            // decrease our refcount (e.g. by expiring out session) without worrying
            // about use-after-free.
            //TODO: ensure we have a copy here
            
            // mSession might be null if this timeout is due to the session being
            // evicted.
            if self.m_session.is_some() {
                // If we timed out _after_ getting an ack for the message, that means
                // the session is probably fine (since our message and the ack got
                // through), so don't mark the session defunct if we got an MRP ack.
                if !got_mrp_ack {
                    if self.m_session.with(|s: &SecureSession| s.is_case_session()).is_ok_and(|b| b) {
                        if self.m_session.with_mut(|s: &mut SecureSession| s.mark_as_defunct()).is_err() {
                            chip_log_error!(ExchangeManager, "cannot mark session defunct");
                        }
                    }
                    let mut session = self.get_session_handle();
                    session.notify_session_hang();
                }
            }

            let ptr = self as *mut Self;
            if let Some(d) = self.m_delegate.as_mut() {
                //d.on_response_timeout(self as *const Self as _);
                d.on_response_timeout(ptr);
            }

            if close_if_needed {
                self.message_handled();
            }
        }

        fn close(&mut self) {
            #[cfg(feature="chip_exchange_context_detail_logging")]
            {
                chip_log_detail!(ExchangeManager, "ec - close[{}]", chip_log_value_exchange(self));
            }

            self.do_close(false);
            // should release()
        }

        fn abort(&mut self) {
            #[cfg(feature="chip_exchange_context_detail_logging")]
            {
                chip_log_detail!(ExchangeManager, "ec - abort[{}]", chip_log_value_exchange(self));
            }

            self.do_close(true);
            // should release()
        }

        fn match_exchange(&self, session: &SessionHandle, packet_header: &PacketHeader, payload_header: &PayloadHeader) -> bool {
            // A given message is part of a particular exchange if...
            return

                // The exchange identifier of the message matches the exchange identifier of the context.
                (self.m_exchange_id == payload_header.get_exchange_id())

                // AND The Session associated with the incoming message matches the Session associated with the exchange.
                && (self.m_session.contains(session))

                // TODO: This check should be already implied by the equality of session check,
                // It should be removed after we have implemented the temporary node id for PASE and CASE sessions
                && (self.is_encryption_required() == packet_header.is_encrypted())

                // AND The message was sent by an initiator and the exchange context is a responder (IsInitiator==false)
                //    OR The message was sent by a responder and the exchange context is an initiator (IsInitiator==true) (for the broadcast
                //    case, the initiator is ill defined)

                && (payload_header.is_initiator() != self.is_initiator());
        }

        fn handle_message(&mut self, message_counter: u32, payload_header: &PayloadHeader, msg_flags: MessagingFlags, 
            msg_buf: PacketBufferHandle) -> ChipErrorResult
        {
            // We hold a reference to the ExchangeContext here to
            // guard against Close() calls(decrementing the reference
            // count) by the protocol before the CHIP Exchange
            // layer has completed its work on the ExchangeContext.
            //
            // Maybe we don't need this one as long as the we force user call this on the
            // ExchangeContextHandle
            //
            // ExchangeHandle ref(*this);
            
            let is_standalone_ack = payload_header.has_message_type(protocols::secure_channel::MsgType::StandaloneAck.into());
            let is_duplicate = msg_flags.intersects(MessagingFlags::KduplicateMessage);

            let ec_ptr: * mut ExchangeContext = core::ptr::from_ref(self) as _;
            let mut this = scopeguard::guard(self, |ec| {
                // Duplicates and standalone acks are not application-level messages, so they should generally not lead to any state
                // changes.  The one exception to that is that if we have a null mDelegate then our lifetime is not application-defined,
                // since we don't interact with the application at that point.  That can happen when we are already closed (in which case
                // MessageHandled is a no-op) or if we were just created to send a standalone ack for this incoming message, in which case
                // we should treat it as an app-level message for purposes of our state.
                if (is_standalone_ack || is_duplicate) && ec.m_delegate.is_some() {
                    return;
                }
                ec.message_handled()
            });

            if this.m_session.with(|session: &Session| session.allows_mrp()).is_ok_and(|b| b) {
                if this.m_dispatch.is_reliable_transmission_allowed() {
                    if !msg_flags.intersects(MessagingFlags::KduplicateMessage) && payload_header.is_ack_msg() &&
                        payload_header.get_ack_message_counter().is_some()
                    {
                        this.handle_rcvd_ack(payload_header.get_ack_message_counter().clone().unwrap());
                    }

                    if payload_header.is_needs_ack() {
                        // An acknowledgment needs to be sent back to the peer for this message on this exchange,
                        let _ = this.handle_needs_ack(message_counter, msg_flags).inspect_err(|e| {
                            chip_log_error!(ExchangeManager, "handle needs ack error: {}", e);
                        });
                    }
                }

                if this.is_ack_pending() && this.m_delegate.is_none() {
                    // The incoming message wants an ack, but we have no delegate, so
                    // there's not going to be a response to piggyback on.  Just flush the
                    // ack out right now.
                    this.flush_acks()?;
                }

                // The SecureChannel::StandaloneAck message type is only used for MRP; do not pass such messages to the application layer.
                if is_standalone_ack {
                    return chip_ok!();
                }
            } // allows mrp

            // Since the message is duplicate, let's not forward it up the stack
            if is_duplicate {
                return chip_ok!();
            }

            if this.m_session.with(|session: &Session| session.allows_mrp()).is_ok_and(|b| b) {
                if this.is_ephemeral_exchange() {
                    // The EphemeralExchange has done its job, since StandaloneAck is sent in previous FlushAcks() call.
                    return chip_ok!();
                }

                if this.is_waiting_for_ack() {
                    // The only way we can get here is a spec violation on the other side:
                    // we sent a message that needs an ack, and the other side responded
                    // with a message that does not contain an ack for the message we sent.
                    // Just drop this message; if we delivered it to our delegate it might
                    // try to send another message-needing-an-ack in response, which would
                    // violate our internal invariants.
                    chip_log_error!(ExchangeManager, "Dropping message without piggyback ack when we are waiting for an ack.");
                    return Err(chip_error_incorrect_state!());
                }
            } // allow mrp
              
            // Set kFlagReceivedAtLeastOneMessage to true since we have received at least one new application level message
            this.set_has_received_at_least_one_message(true);

            // Don't send messages on to our delegate if our dispatch does not allow
            // those messages.  Those messages should also not be treated as responses,
            // since if our delegate is expecting a response we will not notify it about
            // these messages.
            if this.m_dispatch.message_permitted(payload_header.get_protocol_id(), payload_header.get_message_type()) {
                if this.is_response_expected() {
                    // Since we got the response, cancel the response timer.
                    this.cancel_response_timer();

                    // If the context was expecting a response to a previously sent message, this message
                    // is implicitly that response.
                    this.set_response_expected(false);
                }

                if let Some(delegate) = this.m_delegate.as_mut() {
                    return delegate.on_message_received(ec_ptr, payload_header, msg_buf);
                }
            }

            default_on_message_received(&this, payload_header.get_protocol_id(), payload_header.get_message_type(),
                message_counter, msg_buf);

            chip_ok!()
        }

        fn abort_all_other_communication_on_fabric(&mut self) {
            let fabric_index = match self.m_session.with(|ss: &SecureSession| ss.get_fabric_index()){
                Ok(index) => index,
                Err(_) => {
                    chip_log_error!(ExchangeManager, "abort_all_other_communication_on_fabric called when we don't have a PASE/CASE session");
                    return;
                }
            };

            // Save our session so it does not actually go away.
            let session = match self.m_session.get() {
                Some(session) => session,
                None => {
                    chip_log_error!(ExchangeManager, "abort_all_other_communication_on_fabric no session");
                    return;
                }
            };

            self.set_ignore_session_release(true);
            unsafe {
                if let Some(mgr_ptr) = self.get_exchange_mgr() &&
                    let Some(session_mgr) = mgr_ptr.as_ref().get_session_manager()
                {
                    session_mgr.expire_all_sessions_for_fabric(fabric_index);
                } else {
                    chip_log_error!(ExchangeManager, "no ec manager");
                    return;
                }
            }
            self.m_session.grab_expired_session(session);
            self.set_ignore_session_release(false);
        }
    } // end of ExchangeContextTrait

    impl ReliableMessageContext for ExchangeContext {
        fn base(&self) -> &BaseReliableMessageContext {
            &self.m_reliable_message_context
        }

        fn base_mut(&mut self) -> &mut BaseReliableMessageContext {
            &mut self.m_reliable_message_context
        }


        // Set if this exchange is requesting Sleepy End Device active mode
        fn set_requesting_active_mode(&mut self, _active_mode: bool) {}

        /*
         * Get the reliable message manager that corresponds to this reliable
         * message context.
         */
        fn get_reliable_message_mgr(&self) -> Option<SharedReliableMessageMgr> {
            let mgr = unsafe {
                self.m_exchange_mgr?.as_ref().get_reliable_message_mgr()
            };

            Some(mgr)
        }

        fn get_exchange_context(&mut self) -> &mut ExchangeContext {
            self
        }

        fn get_exchange_context_const(&self) -> &ExchangeContext {
            self
        }
    }


    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{
            chip::{
                chip_lib::{
                    core::{
                        case_auth_tag::CATValues,
                    },
                },
                messaging::{
                    exchange_mgr::ExchangeManager,
                    reliable_message_protocol_config::ReliableMessageProtocolConfig,
                    exchange_message_dispatch::ExchangeMessageDispatchHandle,
                    exchange_context::{
                        Access,
                        shared::{Alloactor, SharedExchangeContext, new_exchange_context_alloactor, try_new_with, try_new_handle_with},
                        exchange_context::ExchangeContext,
                    },
                    exchange_delegate::ExchangeDelegate,
                },
                inet::{
                    ip_address::IPAddress,
                },
                transport::{
                    raw::{
                        message_header::{self, PayloadHeader},
                        peer_address::{self, PeerAddress},
                    },
                    secure_session_table::SecureSessionTable,
                    secure_session::{self, SecureSession},
                    session_mgr::{ SessionManagerTrait, EncryptedPacketBufferHandle},
                    session::{
                        SessionHandle, SharedSession,
                    },
                    group_session::{
                        GroupSessionTable,
                    },
                },
                system::{
                    system_packet_buffer::PacketBufferHandle,
                    system_layer::{Layer, TimerCallbackContext, TimerCompleteCallback},
                    system_clock::{
                        Timeout,
                    },
                },
                FabricIndex, ScopedNodeId,
            },

            ChipErrorResult, chip_ok, ChipError,
            chip_core_error, chip_sdk_error,
        };

        use core::ptr::{self, NonNull, addr_of, addr_eq, null_mut, addr_of_mut};
        use core::sync::atomic::{Ordering, AtomicUsize, AtomicU8, AtomicU32};

        fn get_session_handle(table: &mut SecureSessionTable) -> SessionHandle {
            let cat = CATValues::new();
            let config = ReliableMessageProtocolConfig::new();
            let ss = table.create_new_secure_session_for_test(secure_session::Type::Kcase, 0, 1, 2, cat, 1, 1, &config);
            assert!(ss.is_some());
            let ss = ss.unwrap();
            let sh = SessionHandle::new_with(&ss);

            sh
        }

        struct MockDelegate<'a> {
            pub on_exchange_closing_calls: &'a AtomicUsize,
            pub on_response_timeout_calls: &'a AtomicUsize,
            pub message_type: &'a AtomicU8,
            pub ack_counter: Option<&'a AtomicU32>,
        }

        impl<'a> MockDelegate<'a> {
            pub const fn new(on_exchange_closing_calls: &'a AtomicUsize, on_response_timeout_calls: &'a AtomicUsize,
                message_type: &'a AtomicU8, ack_counter: Option<&'a AtomicU32>) -> Self {
                Self {
                    on_exchange_closing_calls,
                    on_response_timeout_calls,
                    message_type,
                    ack_counter,
                }
            }
        }

        impl ExchangeDelegateTrait for MockDelegate<'_> {
            fn on_message_received(&mut self, _ec: *mut ExchangeContext, payload_header: &PayloadHeader, _payload: PacketBufferHandle) -> ChipErrorResult {
                if self.ack_counter.is_none() {
                    return Err(chip_error_incorrect_state!());
                }

                self.message_type.store(payload_header.get_message_type(), Ordering::Relaxed);
                if let Some(c) = payload_header.get_ack_message_counter() 
                 && let Some(ac) = self.ack_counter
                {
                    ac.store(*c, Ordering::Relaxed);
                } else {
                    self.ack_counter = None;
                }

                chip_ok!()
            }

            fn on_response_timeout(&mut self, _ec: *mut ExchangeContext) {
                //self.on_response_timeout_calls += 1;
                self.on_response_timeout_calls.fetch_add(1, Ordering::Relaxed);
            }

            fn on_exchange_closing(&mut self, _ec: *mut ExchangeContext) {
                //self.on_exchange_closing_calls += 1;
                self.on_exchange_closing_calls.fetch_add(1, Ordering::Relaxed);
            }

            fn get_message_dispatch(&self) -> ExchangeMessageDispatchHandle {
                ExchangeMessageDispatchHandle::new_application_exchange_dispatch()
            }
        }

        mod with_mock_session_mgr {
            use super::*;
            use super::super::*;

            struct MockSystemLayer {
                pub ec: TimerCallbackContext,
            }

            impl MockSystemLayer {
                pub fn new() -> Self {
                    Self {
                        ec: null_mut(),
                    }
                }
            }

            impl Layer for MockSystemLayer {

                fn init(&mut self) -> ChipErrorResult {
                    self.ec = null_mut();
                    chip_ok!()
                }

                fn shutdown(&mut self) {}

                fn is_initialized(&self) -> bool { true }

                fn start_timer(&mut self, _delay: Timeout, _complete: TimerCompleteCallback, app_state: TimerCallbackContext) {
                    self.ec = app_state;
                }

                fn cancel_timer(&mut self, _complete: TimerCompleteCallback, _app_state: TimerCallbackContext) {
                    self.ec = null_mut();
                }
            }

            struct MockSessionMgr {
                pub system_layer: MockSystemLayer,
            }

            impl MockSessionMgr {
                pub fn new() -> Self {
                    Self {
                        system_layer: MockSystemLayer::new(),
                    }
                }
            }

            impl SessionManagerTrait for MockSessionMgr {
                fn fabric_removed(&mut self, _fabric_index: FabricIndex) {}

                fn for_each_matching_session(&mut self, _node: &ScopedNodeId, _f: &mut dyn FnMut(&SharedSession)) {}

                fn for_each_matching_session_const(&self, _node: &ScopedNodeId, _f: &mut dyn FnMut(&SharedSession)) {}

                fn for_each_matching_fabric_index_session(&mut self, _fabric_index: FabricIndex, _f: &mut dyn FnMut(&SharedSession)) {}

                fn for_each_matching_fabric_index_session_const(&self, _fabric_index: FabricIndex, _f: &mut dyn FnMut(&SharedSession)) {}

                fn for_each_matching_session_on_logical_fabric(&mut self, _node: &ScopedNodeId, _f: &mut dyn FnMut(&SharedSession)) -> ChipErrorResult { chip_ok!() }

                fn for_each_matching_session_on_logical_fabric_const(&self, _node: &ScopedNodeId, _f: &mut dyn FnMut(&SharedSession)) -> ChipErrorResult { chip_ok!() }

                fn for_each_matching_fabric_index_session_on_logical_fabric(&mut self, _fabric_index: FabricIndex, _f: &mut dyn FnMut(&SharedSession)) -> ChipErrorResult { chip_ok!() }

                fn for_each_matching_fabric_index_session_on_logical_fabric_const(&self, _fabric_index: FabricIndex, _f: &mut dyn FnMut(&SharedSession)) -> ChipErrorResult { chip_ok!() }

                fn system_layer(&mut self) -> Option<&mut dyn Layer> { Some(&mut self.system_layer as _) }

                fn expire_all_sessions_for_fabric(&mut self, _fabric_index: FabricIndex) { }

                fn send_prepared_message(&self, _session_handle: &SessionHandle, _prepared_message: &EncryptedPacketBufferHandle) -> ChipErrorResult { chip_ok!() }
            }


            pub struct TestDispatch {
                pub len: usize,
                pub exchange_id: u16,
                pub first: Option<u8>,
                pub is_ok: bool,
                pub is_reliable_trans_requested: bool,
            }

            impl TestDispatch {
                pub const fn new() -> Self {
                    Self {
                        len: 0,
                        exchange_id: 0,
                        first: None,
                        is_ok: true,
                        is_reliable_trans_requested: false,
                    }
                }
            }

            impl ExchangeMessageDispatch for TestDispatch {
                fn send_message(&mut self, _session_manager: &mut dyn SessionManagerTrait, _session: &SessionHandle, exchange_id: u16,
                    _is_initiator: bool, _eliable_message_context: &mut impl ReliableMessageContext, is_reliable_transmission: bool,
                    _rotocol: protocols::Id, _sg_type: u8, message: PacketBufferHandle) -> ChipErrorResult
                {
                    self.len = message.data_len() as _;
                    self.exchange_id = exchange_id;
                    self.first = message.as_slice().get(0).copied();
                    self.is_reliable_trans_requested = is_reliable_transmission;

                    if self.is_ok {
                        return chip_ok!();
                    }

                    Err(chip_error_internal!())
                }
            }

            #[test]
            fn new() {
                let mgr = ExchangeManager::new();
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, Some(NonNull::from_ref(&delegate)), false);
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    Some(ExchangeDelegate::new_test(delegate)), false);

                assert_eq!(id, ec.get_exchange_id());

                // must close it for safe drop
                ec.do_close(false);
            }

            #[test]
            fn reliable_compare() {
                let mgr = ExchangeManager::new();
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);

                // delegate
                //let delegate = MockDelegate::new();

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, Some(NonNull::from_ref(&delegate)), false);
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);

                let ep = addr_of!(ec);
                let rp: *const dyn crate::chip::messaging::reliable_message_context::ReliableMessageContext = addr_of!(ec) as _;

                assert!(addr_eq(ep, rp));

                // must close it for safe drop
                ec.do_close(false);
            }

            #[test]
            fn do_clsoe() {
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, Some(NonNull::from_ref(&delegate)), false);
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                ec.set_response_expected(true);
                assert!(ec.start_response_timer().is_ok());

                //assert_eq!(0, delegate.on_exchange_closing_calls);
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));
                assert_eq!(ptr::addr_of!(ec).cast(), session_mgr.system_layer.ec);
                ec.do_close(true);
                //assert_eq!(1, delegate.on_exchange_closing_calls);
                assert_eq!(1, CLOSE_CALLS.load(Ordering::Relaxed));
                assert_eq!(null_mut(), session_mgr.system_layer.ec);
            }

            #[test]
            fn do_clsoe_twice() {
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, Some(NonNull::from_ref(&delegate)), false);
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                ec.set_response_expected(true);
                assert!(ec.start_response_timer().is_ok());

                //assert_eq!(0, delegate.on_exchange_closing_calls);
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));
                assert_eq!(ptr::addr_of!(ec).cast(), session_mgr.system_layer.ec);
                ec.do_close(true);
                //assert_eq!(1, delegate.on_exchange_closing_calls);
                assert_eq!(1, CLOSE_CALLS.load(Ordering::Relaxed));
                assert_eq!(null_mut(), session_mgr.system_layer.ec);

                ec.do_close(true);
                //assert_eq!(1, delegate.on_exchange_closing_calls);
                assert_eq!(1, CLOSE_CALLS.load(Ordering::Relaxed));
            }

            #[test]
            fn send_message_successfully() {
                let mut alloactor = new_exchange_context_alloactor();
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let expected_payload_len = payload.data_len();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                let ec = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);
                assert!(ec.is_ok());
                let mut ec = ec.unwrap();

                //ec.set_response_timeout(Timeout::from_secs(1));
                let _ = ec.with_mut(|ec: &mut ExchangeContext| {
                    ec.set_response_timeout(Timeout::from_secs(1))
                });

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                //assert!(ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                assert!(ec.with_mut(|ec: &mut ExchangeContext|
                        ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags)).is_ok_and(|r| r.is_ok()));
                // ensure we start the timer
                assert_ne!(ptr::null_mut(), session_mgr.system_layer.ec);
                //ec.do_close(false);
                let _ = ec.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(expected_payload_len, dispatch.len.try_into().unwrap());
                assert_eq!(id, dispatch.exchange_id);
                assert_eq!(Some(1), dispatch.first);
                assert!(dispatch.is_reliable_trans_requested);
            }

            #[test]
            fn send_message_no_ex_mgr() {
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let flags = SendFlags::KexpectResponse;

                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                let mut ec = ExchangeContext::new_with(None, id, sh, true, None, false);
                ec.set_response_timeout(Timeout::from_secs(1));

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                assert!(!ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags).is_ok());
                ec.do_close(false);
            }

            #[test]
            fn send_message_no_session() {
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                ec.set_response_timeout(Timeout::from_secs(1));
                // release the session
                ec.m_session.session_holder.release();

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                assert!(!ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags).is_ok());
                ec.do_close(false);
            }

            #[test]
            fn send_message_not_udp_successfully() {
                let mut alloactor = new_exchange_context_alloactor();
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let expected_payload_len = payload.data_len();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                let ec = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);
                assert!(ec.is_ok());
                let mut ec = ec.unwrap();

                //ec.set_response_timeout(Timeout::from_secs(1));
                let _ = ec.with_mut(|ec: &mut ExchangeContext| {
                    ec.set_response_timeout(Timeout::from_secs(1))
                });

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                //assert!(ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                assert!(ec.with_mut(|ec: &mut ExchangeContext|
                        ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags)).is_ok_and(|r| r.is_ok()));
                //ec.do_close(false);
                let _ = ec.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(expected_payload_len, dispatch.len.try_into().unwrap());
                assert_eq!(id, dispatch.exchange_id);
                assert_eq!(Some(1), dispatch.first);
                assert!(!dispatch.is_reliable_trans_requested);
            }

            #[test]
            fn send_message_auto_request_ack_successfully() {
                let mut alloactor = new_exchange_context_alloactor();
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let expected_payload_len = payload.data_len();
                let flags = SendFlags::KnoAutoRequestAck;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                /*
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                ec.set_response_timeout(Timeout::from_secs(1));
                */

                let ec = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);
                assert!(ec.is_ok());
                let mut ec = ec.unwrap();

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                assert!(ec.with_mut(|ec: &mut ExchangeContext | 
                        ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags)).is_ok_and(|r| r.is_ok()));
                //ec.do_close(false);
                let _ = ec.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(expected_payload_len, dispatch.len.try_into().unwrap());
                assert_eq!(id, dispatch.exchange_id);
                assert_eq!(Some(1), dispatch.first);
                assert!(!dispatch.is_reliable_trans_requested);
            }

            #[test]
            fn send_message_already_set_response_expected() {
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                // set response expected first
                ec.set_response_expected(true);
                ec.set_response_timeout(Timeout::from_secs(1));

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                assert!(!ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                ec.do_close(false);
            }

            #[test]
            fn send_message_group_but_not_initiator() {
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut group_session_table = GroupSessionTable::new();
                let sh = group_session_table.alloc_outgoing_group_session(1, 1);
                assert!(sh.is_ok());
                let sh = sh.unwrap();

                // not initiator
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, false, None, false);
                ec.set_response_timeout(Timeout::from_secs(1));
                // remove initiator flag
                ec.base_mut().m_flags.remove(Flags::KflagInitiator);

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                assert!(!ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                ec.do_close(false);
            }

            #[test]
            fn send_message_not_standalone_ack_successfully() {
                let mut alloactor = new_exchange_context_alloactor();
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let expected_payload_len = payload.data_len();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                let ec = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);
                assert!(ec.is_ok());
                let mut ec = ec.unwrap();
                // setup will_send first to verify if it gets removed after send
                //ec.will_send_message();
                //ec.set_response_timeout(Timeout::from_secs(1));
                let _ = ec.with_mut(|ec: &mut ExchangeContext| {
                    ec.will_send_message();
                    ec.set_response_timeout(Timeout::from_secs(1));
                });

                let protocol_id = protocols::secure_channel::ID;
                // not a standalone ack
                let msg_type = u8::from(protocols::secure_channel::MsgType::PasePake1);

                let mut dispatch = TestDispatch::new();

                //assert!(ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                assert!(ec.with_mut(|ec: &mut ExchangeContext|
                        ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags)).is_ok_and(|r| r.is_ok()));
                //assert!(!ec.base().m_flags.intersects(Flags::KflagWillSendMessage));
                assert!(!ec.with(|ec: &ExchangeContext| ec.base().m_flags.intersects(Flags::KflagWillSendMessage)).is_ok_and(|b| b));
                //ec.do_close(false);
                let _ = ec.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(expected_payload_len, dispatch.len.try_into().unwrap());
                assert_eq!(id, dispatch.exchange_id);
                assert_eq!(Some(1), dispatch.first);
                assert!(dispatch.is_reliable_trans_requested);
            }

            #[test]
            fn send_message_not_expected_response_successfully() {
                let mut alloactor = new_exchange_context_alloactor();
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let expected_payload_len = payload.data_len();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                //let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                let ec = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);
                assert!(ec.is_ok());
                let mut ec = ec.unwrap();

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();

                //assert!(ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                assert!(ec.with_mut(|ec: &mut ExchangeContext | 
                        ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags)).is_ok_and(|r| r.is_ok()));
                // ensure we do NOT start the timer
                //assert_ne!(ptr::addr_of!(ec).cast(), session_mgr.system_layer.ec);
                assert_eq!(null_mut(), session_mgr.system_layer.ec);
                //ec.do_close(false);
                let _ = ec.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(expected_payload_len, dispatch.len.try_into().unwrap());
                assert_eq!(id, dispatch.exchange_id);
                assert_eq!(Some(1), dispatch.first);
                assert!(dispatch.is_reliable_trans_requested);
            }

            #[test]
            fn send_message_failed_and_cancel_timer_and_defunct_session() {
                let mut alloactor = new_exchange_context_alloactor();
                let payload = PacketBufferHandle::new_with_data(&[1,2], 0, 0).unwrap();
                let expected_payload_len = payload.data_len();
                let flags = SendFlags::KexpectResponse;

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));
                let id = 1u16;

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let mut sh = get_session_handle(&mut table);
                // Must set to UDP to ensure the reliabe retransition is required
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                assert!(sh.with_mut(|s: &mut SecureSession| s.set_peer_address(peer_address)).is_ok());

                /*
                let mut ec = ExchangeContext::new_with(Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                ec.set_response_timeout(Timeout::from_secs(1));
                */
                let ec = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    None, false);
                assert!(ec.is_ok());
                let mut ec = ec.unwrap();

                let protocol_id = protocols::secure_channel::ID;
                let msg_type = u8::from(protocols::secure_channel::MsgType::StandaloneAck);

                let mut dispatch = TestDispatch::new();
                dispatch.is_ok = false;

                //assert!(!ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload, &flags).is_ok());
                assert!(ec.with_mut(|ec: &mut ExchangeContext|
                        ec.send_message_id_type_dispatch(&mut dispatch, protocol_id, msg_type, payload.clone(), &flags)).is_ok_and(|r| !r.is_ok()));
                // ensure we do NOT start the timer
                assert_ne!(ptr::addr_of!(ec).cast(), session_mgr.system_layer.ec);
                // ensure the session is defunct
                //assert!(ec.m_session.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));
                assert!(ec.with(|ec: &ExchangeContext|
                        ec.m_session.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b)).is_ok_and(|b| b));
                //ec.do_close(false);
                let _ = ec.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(expected_payload_len, dispatch.len.try_into().unwrap());
                assert_eq!(id, dispatch.exchange_id);
                assert_eq!(Some(1), dispatch.first);
                assert!(dispatch.is_reliable_trans_requested);
            }

            #[test]
            fn matched_exchange() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let payload_header = PayloadHeader::default().set_initiator(false).set_exchange_id(id);
                
                // to ensure is_encrypted() == true
                let packet_header = PacketHeader::default().set_session_id(message_header::KMSG_UNICAST_SESSION_ID_UNSECURED + 1);

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = sh.clone();

                // this imply dispatch::is_encrypted = true
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                assert!(handle.with(
                        |ec: &ExchangeContext| ec.match_exchange(&sh_copy, &packet_header, &payload_header)).is_ok_and(|b| b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn not_matched_exchange_id() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let payload_header = PayloadHeader::default().set_initiator(false).set_exchange_id(id + 1);
                
                // to ensure is_encrypted() == true
                let packet_header = PacketHeader::default().set_session_id(message_header::KMSG_UNICAST_SESSION_ID_UNSECURED + 1);

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = sh.clone();

                // this imply dispatch::is_encrypted = true
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                assert!(handle.with(
                        |ec: &ExchangeContext| ec.match_exchange(&sh_copy, &packet_header, &payload_header)).is_ok_and(|b| !b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn not_matched_exchange_session() {
                let mut alloactor = new_exchange_context_alloactor();
                let id = 1u16;
                let payload_header = PayloadHeader::default().set_initiator(false).set_exchange_id(id);
                
                // to ensure is_encrypted() == true
                let packet_header = PacketHeader::default().set_session_id(message_header::KMSG_UNICAST_SESSION_ID_UNSECURED + 1);

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = get_session_handle(&mut table);

                // this imply dispatch::is_encrypted = true
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                assert!(handle.with(
                        |ec: &ExchangeContext| ec.match_exchange(&sh_copy, &packet_header, &payload_header)).is_ok_and(|b| !b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn not_matched_exchange_encryption() {
                let mut alloactor = new_exchange_context_alloactor();
                let id = 1u16;
                let payload_header = PayloadHeader::default().set_initiator(false).set_exchange_id(id);
                
                // to ensure is_encrypted() == false
                let packet_header = PacketHeader::default().set_session_id(message_header::KMSG_UNICAST_SESSION_ID_UNSECURED).
                    set_session_type(message_header::header::SessionType::KUnicastSession);

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = sh.clone();

                // this imply dispatch::is_encrypted = true
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                assert!(handle.with(
                        |ec: &ExchangeContext| ec.match_exchange(&sh_copy, &packet_header, &payload_header)).is_ok_and(|b| !b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn not_matched_exchange_initiator() {
                let mut alloactor = new_exchange_context_alloactor();
                let id = 1u16;
                // set initiator = true
                let payload_header = PayloadHeader::default().set_initiator(true).set_exchange_id(id);
                
                // to ensure is_encrypted() == true
                let packet_header = PacketHeader::default().set_session_id(message_header::KMSG_UNICAST_SESSION_ID_UNSECURED + 1);

                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = sh.clone();

                // this imply dispatch::is_encrypted = true
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, None, false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                assert!(handle.with(
                        |ec: &ExchangeContext| ec.match_exchange(&sh_copy, &packet_header, &payload_header)).is_ok_and(|b| !b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn notify_response_timeout() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                // to ensure calling on session defunct
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_waiting_for_response_or_ack(true));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.notify_response_timeout(false));
                assert_eq!(1, TIMEOUT_CALLS.load(Ordering::Relaxed));
                // session is NOT active
                assert!(sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn notify_response_timeout_and_close() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // ensure initiator is false to trigger close calls
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                // to ensure calling on session defunct
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_waiting_for_response_or_ack(true));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.notify_response_timeout(true));
                assert_eq!(1, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(1, CLOSE_CALLS.load(Ordering::Relaxed));
                // session is NOT active
                assert!(sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // no need to close
                //let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn on_session_released() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let mut sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // initiator = false to ensure send_expected is false
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_response_expected(true));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));
                // release session
                sh_copy.notify_session_released();
                assert_eq!(1, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(1, CLOSE_CALLS.load(Ordering::Relaxed));
            }

            #[test]
            fn on_session_released_send_expected() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let mut sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, true, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_response_expected(true));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));
                // release session
                sh_copy.notify_session_released();
                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(1, CLOSE_CALLS.load(Ordering::Relaxed));
            }

            #[test]
            fn on_session_released_after_close() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let mut sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // initiator = false to ensure send_expected is false
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_response_expected(true));
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                // release session
                sh_copy.notify_session_released();
                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
            }

            #[test]
            fn ignore_on_session_released() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let mut sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // initiator = false to ensure send_expected is false
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_response_expected(true));
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_ignore_session_release(true));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));
                // release session
                sh_copy.notify_session_released();
                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn handle_message_successfully() {
                let mut alloactor = new_exchange_context_alloactor();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let session_mgr = MockSessionMgr::new();
                let _ = mgr.init(Some(NonNull::from_ref(&session_mgr)));

                // to create a secure session
                let mut table = SecureSessionTable::new();
                let sh = get_session_handle(&mut table);
                let mut sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // initiator = false to ensure send_expected is false
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_response_expected(true));
                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.set_ignore_session_release(true));

                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));
                // release session
                sh_copy.notify_session_released();
                assert_eq!(0, TIMEOUT_CALLS.load(Ordering::Relaxed));
                assert_eq!(0, CLOSE_CALLS.load(Ordering::Relaxed));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            //TODO: test handle_message once reliable_message_mgr is rady

        } // end of with_mock_session_mgr

        mod with_session_mgr {
            use super::*;
            use super::super::*;
            use crate::{
                chip::{
                    transport::{
                        session_mgr::tests::prelude::*,
                    },
                },
            };
            #[test]
            fn abort_all_other_communication_on_fabric_successfully() {
                let mut alloactor = new_exchange_context_alloactor();

                let rs = setup();
                assert!(rs.is_ok());
                let mut rs = rs.unwrap();

                // to create a secure session
                let sh = get_session_handle(rs.sm.get_secure_sessions());
                let sh_copy = sh.clone();
                // session is active
                assert!(!sh_copy.with(|s: &SecureSession| s.is_defunct()).is_ok_and(|b| b));

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let _ = mgr.init(Some(NonNull::from_ref(&rs.sm)));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // initiator = false to ensure send_expected is false
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.abort_all_other_communication_on_fabric());

                // session is NOT active
                assert!(sh_copy.with(|s: &SecureSession| s.is_pending_eviction()).is_ok_and(|b| b));

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }

            #[test]
            fn abort_all_other_communication_on_fabric_not_secure_session() {
                let mut alloactor = new_exchange_context_alloactor();

                let rs = setup();
                assert!(rs.is_ok());
                let mut rs = rs.unwrap();

                // to create a non-secure session
                let config = ReliableMessageProtocolConfig::new();
                let peer_address = PeerAddress::new_addr_type(IPAddress::ANY, peer_address::Type::KUdp);
                let sh = rs.sm.create_unauthenticated_session(&peer_address, &config);
                assert!(sh.is_some());
                let sh = sh.unwrap();

                let id = 1u16;
                let mut mgr = ExchangeManager::new();
                let _ = mgr.init(Some(NonNull::from_ref(&rs.sm)));

                // delegate
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER));

                // initiator = false to ensure send_expected is false
                let handle = try_new_handle_with(addr_of_mut!(alloactor), Some(NonNull::from_ref(&mgr)), id, sh, false, 
                    Some(ExchangeDelegate::new_test(delegate)), false);
                assert!(handle.is_ok());
                let mut handle = handle.unwrap();

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.abort_all_other_communication_on_fabric());

                let _ = handle.with_mut(|ec: &mut ExchangeContext| ec.do_close(false));
            }
        } // end of with_session_mgr
    } // end of mod tests
} // end of mod exchange context

pub use exchange_context::{ExchangeContext, ExchangeSessionHolder};
pub use shared::{ExchangeContextHandle, WeakExchangeContextHandle};
