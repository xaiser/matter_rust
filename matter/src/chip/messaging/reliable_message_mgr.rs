use crate::{
    chip::{
        chip_lib::{
            core::{
                chip_config::CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS,
                node_id::KUNDEFINED_NODE_ID,
                data_model_types::KUNDEFINED_FABRIC_INDEX,
            },
            support::{
                iterators::Loop,
                logging::text_only_logging::chip_log_value_exchange,
            },
        },
        messaging::{
            reliable_message_context::ReliableMessageContext,
            exchange_context::{
                ExchangeContext, ExchangeContextHandle as ExchangeHandle, Access, WeakExchangeContextHandle,
                ExchangeContextTrait, ExchangeContextHandle,
            },
            reliable_message_analytics_delegate::{
                self, TransmitEvent, ReliableMessageAnalyticsDelegate, EventType, ReliableMessageAnalyticsDelegateTrait
            },
            reliable_message_protocol_config::{
                CHIP_CONFIG_MRP_RETRY_INTERVAL_SECOND_BOOST, ReliableMessageProtocolConfig,
                CHIP_CONFIG_RMP_DEFAULT_MAX_RETRANS,
            },
        },
        transport::{
            session_mgr::{
                EncryptedPacketBufferHandle,
            },
            session_update_delegate::SessionUpdateDelegate,
            session::{self, SessionHandle, SessionAccess, SessionBase, Session},
            secure_session::SecureSession,
            unauthenticated_session::UnauthenticatedSession,
            session_update_delegate::SessionUpdateDelegateTrait,
        },
        system::{
            system_clock::{
                self, Timestamp, Timeout, get_monotonic_timestamp,
            },
            system_layer::{Layer, TimerCallbackContext},
            LayerImpl,
        },
        tracing,
    },
    verify_or_die,
    ChipErrorResult,
    chip_error_no_memory,
    chip_error_incorrect_state,
    chip_error_internal,
    chip_ok,

    chip_static_assert,

    chip_log_error,
    chip_log_progress,

    matter_log_metric,
};

#[cfg(feature="rmp_tickless_debug")]
use crate::chip_log_detail;

#[cfg(feature="rmp_tickless_debug")]
use core::ptr::addr_of;

use core::time::Duration;
use core::ptr::NonNull;

// TODO: make this config-able
static ADDITIONAL_MRP_BACKOFF_TIME: Duration = CHIP_CONFIG_MRP_RETRY_INTERVAL_SECOND_BOOST;

fn notify_message_send_analytics_with_entry_handle(delegate: Option<&ReliableMessageAnalyticsDelegate>, entry: &EntryHandle, session_handle: &SessionHandle, event_type: EventType) {
    #[cfg(feature="chip_config_mrp_analytics_enabled")]
    {
        let Ok((message_counter, send_count)) = entry.with(|entry: &RetransTableEntry| 
            (entry.retained_buf.get_message_counter(), entry.send_count)) else { return; };

        notify_message_send_analytics(delegate, message_counter, send_count, session_handle, event_type)
    }
}

fn notify_message_send_analytics_with_entry(delegate: Option<&ReliableMessageAnalyticsDelegate>, entry: &RetransTableEntry, session_handle: &SessionHandle, event_type: EventType) {
    #[cfg(feature="chip_config_mrp_analytics_enabled")]
    {
        notify_message_send_analytics(delegate, entry.retained_buf.get_message_counter(), entry.send_count, session_handle, event_type)
    }
}

fn notify_message_send_analytics(delegate: Option<&ReliableMessageAnalyticsDelegate>, message_counter: u32, send_count: u8, session_handle: &SessionHandle, event_type: EventType) {
    #[cfg(feature="chip_config_mrp_analytics_enabled")]
    {
        let Ok((is_case, fabric_index, destination)) = session_handle.with(|ss: &SecureSession| {
            (ss.is_case_session(), ss.get_fabric_index(), ss.get_peer_node_id())
        }) else { return; };

        // For now we only support sending analytics for messages being sent over an established CASE session.
        if !is_case {
            return;
        }

        let Some(analytics_delegate) = delegate else { return; };

        /*
        let Ok((message_counter, send_count)) = entry.with(|entry: &RetransTableEntry| 
            (entry.retained_buf.get_message_counter(), entry.send_count)) else { return; };
        */

        let mut event = TransmitEvent {
            node_id: destination,
            fabric_index,
            session_type: reliable_message_analytics_delegate::SessionType::KestablishedCase,
            event_type : event_type.clone(),
            message_counter,
            retransmission_count: None,
            ack_latency_ms: None,
        };

        if event.event_type == EventType::Kretransmission {
            event.retransmission_count = Some(send_count);
        }

        if event.event_type == EventType::Kacknowledged {
            let now = system_clock::get_monotonic_timestamp();
            event.ack_latency_ms = now.checked_sub(now);
        }

        analytics_delegate.on_transmit_event(&event);
    }
}

/*
 *    This class is part of the CHIP Reliable Messaging Protocol and is used
 *    to keep track of CHIP messages that have been sent and are expecting an
 *    acknowledgment back. If the acknowledgment is not received within a
 *    specific timeout, the message would be retransmitted from this table.
 *
 */
pub(super) struct RetransTableEntry {
    pub(super) ec: ExchangeHandle,                        /* The context for the stored CHIP message. */
    pub(super) retained_buf: EncryptedPacketBufferHandle,  /* The packet buffer holding the CHIP message. */
    pub(super) next_retrans_time: Timestamp, /* A counter representing the next retransmission time for the message. */
    /* The number of times we have tried to send this entry, including both successfully and failure send. */
    pub(super) send_count: u8,                        

    #[cfg(feature="chip_config_mrp_analytics_enabled")]
    pub(super) initial_sent_time: Timestamp /* Timestamp when the initial message was sent */
}

impl RetransTableEntry {
    pub fn new(mut ec_handle: ExchangeHandle) -> Self {
        let _ = ec_handle.with_mut(|ec: &mut ExchangeContext| {
            ec.set_waiting_for_ack(true)
        }).inspect_err(|_| chip_log_error!(ExchangeManager, "cannot access ec in retrans entry creation"));

        Self {
            ec: ec_handle,
            retained_buf: EncryptedPacketBufferHandle::default(),
            next_retrans_time: Timestamp::default(),
            send_count: 0,

            #[cfg(feature="chip_config_mrp_analytics_enabled")]
            initial_sent_time: Timestamp::default(),
        }
    }

    pub fn has_exchange_context(&self, other_ec: *const ExchangeContext) -> bool {
        ExchangeHandle::value_ptr_eq(&self.ec, other_ec)
    }
}

mod retrans_table {
    use super::RetransTableEntry;
    use crate::{
        chip::{
            chip_lib::{
                core::reference_counted::rc::{DefaultAlloactor, Rc},
                support::{
                    iterators::Loop,
                },
            },
            messaging::{
                reliable_message_context::ReliableMessageContext,
                reliable_message_protocol_config::CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE,
                exchange_context::ExchangeContext,
            },
            transport::{
                session_update_delegate::SessionUpdateDelegate,
            },
        }
    };
    use core::cell::RefCell;
    use core::ptr::addr_of_mut;

    const ALLOACTOR_CAP: usize = CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE;
    type Alloactor = DefaultAlloactor<RefCell<RetransTableEntry>, ALLOACTOR_CAP>;
    type SharedEntry = Rc<RefCell<RetransTableEntry>, Alloactor>;

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum EntryAccessError {
        Deny,
    }

    pub trait EntryAccess {
        fn with<R>(&self, f: impl FnMut(&RetransTableEntry) -> R) -> Result<R, EntryAccessError>;
        fn with_mut<R>(&mut self, f: impl FnMut(&mut RetransTableEntry) -> R) -> Result<R, EntryAccessError>;
    }

    fn try_new_shared(entry: RetransTableEntry, alloactor: * mut Alloactor) -> Option<SharedEntry> {
        SharedEntry::try_new_in(RefCell::new(entry), alloactor).ok()
    }

    pub struct EntryHandle {
        inner: SharedEntry,
    }

    impl Clone for EntryHandle {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    impl EntryHandle {
        pub fn try_new(entry: RetransTableEntry, alloactor: * mut Alloactor) -> Option<Self> {
            Some(Self {
                inner: try_new_shared(entry, alloactor)?,
            })
        }

        #[cfg(test)]
        pub(super) fn inner(&self) -> &SharedEntry {
            &self.inner
        }
    }

    impl EntryAccess for EntryHandle {
        fn with<R>(&self, mut f: impl FnMut(&RetransTableEntry) -> R) -> Result<R, EntryAccessError> {
            if let Ok(entry) = self.inner.try_borrow() {
                return Ok(f(&entry));
            } else {
                return Err(EntryAccessError::Deny);
            }
        }

        fn with_mut<R>(&mut self, mut f: impl FnMut(&mut RetransTableEntry) -> R) -> Result<R, EntryAccessError> {
            if let Ok(mut entry) = self.inner.try_borrow_mut() {
                return Ok(f(&mut entry));
            } else {
                return Err(EntryAccessError::Deny);
            }
        }
    }

    pub struct Table {
        pub m_entries: [Option<EntryHandle>; ALLOACTOR_CAP],
        m_pool: Alloactor,
    }

    impl Table {
        pub const fn new() -> Self {
            Self {
                m_entries: [const { None }; ALLOACTOR_CAP],
                m_pool: Alloactor::new(),
            }
        }

        pub fn create(&mut self, entry: RetransTableEntry) -> Option<EntryHandle> {
            for current in &mut self.m_entries {
                if current.is_none() {
                    *current = Some(EntryHandle::try_new(entry, addr_of_mut!(self.m_pool))?);

                    return current.clone();
                }
            }

            None
        }

        pub fn release(&mut self, entry: &EntryHandle) {
            for active in self.m_entries.iter_mut().filter(|e| e.as_ref().is_some_and(|e| {
                if SharedEntry::ptr_eq(&e.inner, &entry.inner) {
                    true
                } else {
                    false
                }
            })) {
                *active = None;
            }
        }

        pub fn release_at(&mut self, rc: &impl ReliableMessageContext) {
            // TODO: must find a more reliable way to delete becauses pointer compare like this is
            // not safe.
            let ec = rc.get_exchange_context_const();
            for active in self.m_entries.iter_mut().filter(|e| e.as_ref().is_some_and(|e| {
                e.with(|entry: &RetransTableEntry| {
                    entry.has_exchange_context(ec)
                }).is_ok_and(|b| b)
            })) {
                *active = None;
                break;
            }
        }

        pub fn release_at_index(&mut self, index: usize) {
            if let Some(e) = self.m_entries.get_mut(index) {
                *e = None;
            }
        }

        pub fn release_all(&mut self) {
            self.m_entries = [const { None }; ALLOACTOR_CAP];
        }

        pub fn for_each_active_object<F>(&mut self, mut f: F) -> Loop
        where
            F: FnMut(&mut EntryHandle) -> Loop
        {
            for active in self.m_entries.iter_mut().filter(|e| e.is_some()) {
                if f(active.as_mut().unwrap()) == Loop::Break {
                    return Loop::Break;
                }
            }

            Loop::Finish
        }

        pub fn for_each_active_entry<F>(&mut self, mut f: F) -> Loop
        where
            F: FnMut(&mut RetransTableEntry) -> Loop
        {
            return self.for_each_active_object(|entry_handle: &mut EntryHandle| {
                match entry_handle.with_mut(|entry: &mut RetransTableEntry| {
                    f(entry)
                }) 
                {
                    Ok(next_loop) => {
                        return next_loop;
                    },
                    Err(_) => {
                        return Loop::Break;
                    },
                }
            });
        }

        pub fn for_each_active_entry_const<F>(&self, mut f: F) -> Loop
        where
            F: FnMut(&RetransTableEntry) -> Loop
        {
            return self.for_each_active_object_const(|entry_handle: &EntryHandle| {
                match entry_handle.with(|entry: &RetransTableEntry| {
                    f(entry)
                }) 
                {
                    Ok(next_loop) => {
                        return next_loop;
                    },
                    Err(_) => {
                        return Loop::Break;
                    },
                }
            });
        }

        pub fn for_each_active_object_const<F>(&self, mut f: F) -> Loop
        where
            F: FnMut(&EntryHandle) -> Loop
        {
            for active in self.m_entries.iter().filter(|e| e.is_some()) {
                if f(active.as_ref().unwrap()) == Loop::Break {
                    return Loop::Break;
                }
            }

            Loop::Finish
        }

        pub fn allocated(&self) -> usize {
            self.m_entries.iter().fold(0, |mut count, e| {
                if e.is_some() {
                    count += 1;
                }
                count
            })
        }

        pub fn len(&self) -> usize {
            self.m_entries.len()
        }

        pub fn get_mut(&mut self, index: usize) -> Option<&mut EntryHandle> {
            self.m_entries.get_mut(index).map(|e| e.as_mut())?
        }
    } // end of table impl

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
                transport::{
                    secure_session,
                    session_mgr::tests::prelude::*,
                    session::SessionHandle,
                    secure_session_table::SecureSessionTable,
                },
                messaging::{
                    exchange_context::{
                        shared::{new_exchange_context_alloactor, Alloactor as ECAllactor, try_new_handle_with},
                        ExchangeContext, Access, ExchangeContextTrait, ExchangeContextHandle,
                    },
                    exchange_mgr::ExchangeManager,
                    reliable_message_protocol_config::ReliableMessageProtocolConfig,
                },
            },
        };
        use core::ptr::NonNull;

        struct TestContext<'a> {
            pub rs: Resource<'a>,
            pub ec_alloactor: ECAllactor,
            pub ec_mgr: ExchangeManager,
        }

        impl TestContext<'static> {
            pub fn setup() -> (Self, ExchangeContextHandle) {
                let mut ctx = Self {
                    rs: setup().unwrap(),
                    ec_alloactor: new_exchange_context_alloactor(),
                    ec_mgr: ExchangeManager::new(),
                };

                // create a session
                let config = ReliableMessageProtocolConfig::new();
                let ss_result = ctx.rs.sm.get_secure_sessions().create_new_secure_session_for_test(
                    secure_session::Type::Kcase, 
                    TEST_SESSION_ID,
                    TEST_NODE_ID,
                    TEST_NODE_ID + 1,
                    CATValues::new(),
                    TEST_SESSION_ID + 1,
                    TEST_FABRIC_INDEX,
                    &config,
                    );
                assert!(ss_result.is_some());
                let ss = ss_result.unwrap();
                let session_handle = SessionHandle::new_with(&ss);

                // create a Exchange Context
                let id = 1u16;
                let _ = ctx.ec_mgr.init(Some(NonNull::from_ref(&ctx.rs.sm)));
                let ec_handle = try_new_handle_with(addr_of_mut!(ctx.ec_alloactor), Some(NonNull::from_ref(&ctx.ec_mgr)), 
                    id, session_handle, false, None, false);
                assert!(ec_handle.is_ok());
                let mut ec_handle = ec_handle.unwrap();
                let _ = ec_handle.with_mut(|ec: &mut ExchangeContext| ec.close());

                (ctx, ec_handle)
            }
        }

        #[test]
        fn create_entry_successfully() {
            let mut table = Table::new();
            let (_ctx, ec_handle) = TestContext::setup();

            assert!(table.create(RetransTableEntry::new(ec_handle)).is_some());
            assert_eq!(1, table.allocated());
        }

        #[test]
        fn create_too_much() {
            let mut table = Table::new();
            let (_ctx, ec_handle) = TestContext::setup();
            let mut entries: [Option<EntryHandle>; CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE] = 
                [const { None }; CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE];

            for e in &mut entries {
                let handle = table.create(RetransTableEntry::new(ec_handle.clone()));
                assert!(handle.is_some());
                *e = handle;
            }

            assert!(table.create(RetransTableEntry::new(ec_handle)).is_none());
            assert_eq!(CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE, table.allocated());
        }

        #[test]
        fn create_and_release() {
            let mut table = Table::new();
            let (_ctx, ec_handle) = TestContext::setup();

            let handle = table.create(RetransTableEntry::new(ec_handle.clone()));
            assert!(handle.is_some());
            let handle = handle.unwrap();
            assert_eq!(1, table.allocated());

            table.release(&handle);
            assert_eq!(0, table.allocated());
            // release not existed entry is no-effect
            table.release(&handle);
        }

        #[test]
        fn create_and_release_at() {
            let mut table = Table::new();
            let (_ctx, ec_handle) = TestContext::setup();

            let handle = table.create(RetransTableEntry::new(ec_handle.clone()));
            assert!(handle.is_some());
            let _handle = handle.unwrap();
            assert_eq!(1, table.allocated());

            assert!(ec_handle.with(|ec: &ExchangeContext| {
                table.release_at(ec)
            }).is_ok());

            assert_eq!(0, table.allocated());
        }

        #[test]
        fn for_each() {
            let mut table = Table::new();
            let (_ctx, ec_handle) = TestContext::setup();
            let mut entries: [Option<EntryHandle>; CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE] = 
                [const { None }; CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE];

            for e in &mut entries {
                let handle = table.create(RetransTableEntry::new(ec_handle.clone()));
                assert!(handle.is_some());
                *e = handle;
            }

            let mut count = 0usize;

            table.for_each_active_object(|_handle: &mut EntryHandle| {
                count += 1;

                Loop::Continue
            });

            assert_eq!(CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE, count);
        }
    } // end of mode tests
}

use retrans_table::{Table as RetransTable, EntryHandle, EntryAccess};

struct ExchangeContexetPool {
    inner: [Option<WeakExchangeContextHandle>; CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS],
}

impl ExchangeContexetPool {
    pub const fn new() -> Self {
        Self {
            inner: [const { None }; CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS],
        }
    }

    pub fn new_with(pool: [Option<WeakExchangeContextHandle>; CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS]) -> Self {
        Self {
            inner: pool,
        }
    }

    pub fn add(&mut self, ec: WeakExchangeContextHandle) -> ChipErrorResult {
        for current in &mut self.inner {
            if current.is_none() {
                *current = Some(ec);

                return chip_ok!();
            }
        }

        Err(chip_error_no_memory!())
    }

    pub fn release(&mut self, ec: WeakExchangeContextHandle) {
        for option_weak_ec in &mut self.inner {
            let mut found = false;
            if let Some(weak_ec) = option_weak_ec &&
                let Ok(inner_handle) = weak_ec.get_handle() &&
                    let Ok(handle) = ec.get_handle()
            {
                if ExchangeContextHandle::ptr_eq(&inner_handle, &handle) {
                    found = true;
                }
            }

            if found {
                *option_weak_ec = None;
                break;
            }
        }
    }

    pub fn for_each_active_object<F>(&mut self, mut f: F)
        where
            F: FnMut(&mut ExchangeContext)
    {
        for option_weak_ec in &mut self.inner {
            if let Some(weak_ec) = option_weak_ec
            {
                let _ = weak_ec.with_mut(|ec: &mut ExchangeContext| {
                    f(ec)
                });
            }
        }
    }

    pub fn allocated(&self) -> usize {
        self.inner.iter().fold(0, |mut count, e| {
            if e.is_some() {
                count += 1;
            }
            count
        })
    }
}

impl Drop for RetransTableEntry {
    fn drop(&mut self) {
        let _ = self.ec.with_mut(|ec: &mut ExchangeContext| {
            ec.set_waiting_for_ack(false)
        });
    }
}

pub fn timeout(_system_layer: *mut u8, app_state: TimerCallbackContext) {
    let ptr: * mut ReliableMessageMgr = app_state.cast();
    let mgr = unsafe {
        if let Some(mgr) = ptr.as_mut() {
            mgr
        } else {
            verify_or_die!(false);
            return;
        }
    };

    #[cfg(feature="rmp_tickless_debug")]
    {
        chip_log_detail!(ExchangeManager, "ReliableMessageMgr::Timeout");
    }

    // Execute any actions that are due this tick
    mgr.execute_actions();

    // Calculate next physical wakeup
    mgr.start_timer();
}

pub struct ReliableMessageMgr {
    m_context_pool: ExchangeContexetPool,
    m_system_layer: Option<NonNull<LayerImpl>>,
    // ReliableMessageProtocol Global tables for timer context
    m_retrans_table: RetransTable,
    m_session_update_delegate: Option<SessionUpdateDelegate>,
    m_analytics_delegate: Option<ReliableMessageAnalyticsDelegate>,
}

pub type SharedReliableMessageMgr = NonNull<ReliableMessageMgr>;

impl Default for ReliableMessageMgr {
    fn default() -> Self {
        Self::new()
    }
}

impl ReliableMessageMgr {
    pub const fn new() -> Self {
        Self {
            m_context_pool: ExchangeContexetPool::new(),
            m_system_layer: None,
            m_retrans_table: RetransTable::new(),
            m_session_update_delegate: None,
            m_analytics_delegate: None,
        }
    }

    pub fn new_with(pool: [Option<WeakExchangeContextHandle>; CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS]) -> Self {
        Self {
            m_context_pool: ExchangeContexetPool::new_with(pool),
            ..Default::default()
        }
    }

    pub fn init(&mut self, system: Option<NonNull<LayerImpl>>) {
        self.m_system_layer = system;
    }

    pub fn execute_actions(&mut self) {
        let now = get_monotonic_timestamp();

        #[cfg(feature="rmp_tickless_debug")]
        {
            chip_log_detail!(ExchangeManager, "ReliableMessageMgr::ExecuteActions at {:#X}ms", now.as_millis());
        }

        self.m_context_pool.for_each_active_object(|ec: &mut ExchangeContext| {
            if ec.is_ack_pending() {
                if ec.next_ack_time() <= now {
                    #[cfg(feature="rmp_tickless_debug")]
                    {
                        chip_log_detail!(ExchangeManager, "ReliableMessageMgr::ExecuteActions sending ACK {:p}", ec as *const ExchangeContext);
                    }
                    let _ = ec.send_standalone_ack_message().inspect_err(|e| chip_log_error!(ExchangeManager, 
                            "ReliableMessageMgr::ExecuteActions send ACK error {}", e));
                }
            }
        });

        enum EntryAction {
            Noop,
            Release,
            Send,
        }

        // Retransmit / cancel anything in the retrans table whose retrans timeout has expired
        let analytics_delegate = self.m_analytics_delegate.clone();
        for i in 0..self.m_retrans_table.len() {
            let op = {
                let Some(active_entry) = self.m_retrans_table.get_mut(i) else {
                    continue;
                };

                active_entry.with_mut(|entry: &mut RetransTableEntry |{
                    if entry.next_retrans_time > now {
                        return EntryAction::Noop;
                    }

                    verify_or_die!(!entry.retained_buf.is_null());

                    // Don't check whether the session in the exchange is valid, because when the session is released, the retrans entry is
                    // cleared inside ExchangeContext::OnSessionReleased, so the session must be valid if the entry exists.
                    // TODO: not sure about this
                    let Ok(mut session) = entry.ec.with(|ec: &ExchangeContext| ec.get_session_handle()) else {
                        verify_or_die!(false);
                        return EntryAction::Noop;
                    };
                    let send_count = entry.send_count;
                    let message_counter = entry.retained_buf.get_message_counter();
                    #[cfg(any(feature="chip_error_logging", feature="chip_progress_logging"))]
                    let (fabric_index, destination) = {
                        let mut destination = KUNDEFINED_NODE_ID;
                        let _ = session.with(|s: &SecureSession| destination = s.get_peer_node_id());
                        let fabric_index = session.with(|s: &Session| s.get_fabric_index()).unwrap_or(KUNDEFINED_FABRIC_INDEX);

                        (fabric_index, destination)
                    };

                    let (session_logging_id, session_type) = session.with(|s: &Session| (s.session_id_for_logging(), s.get_session_type())).unwrap_or((0u16, session::SessionType::KUndefined));
                    if usize::from(send_count) == CHIP_CONFIG_RMP_DEFAULT_MAX_RETRANS {
                        // Make sure our exchange stays alive until we are done working with it.
                        let _ec_copy = entry.ec.clone();
                        let _ = entry.ec.with(|ec: &ExchangeContext| { chip_log_error!(ExchangeManager,
                                "<<{} [E:{} S:{} M:{}] ({}) Msg Retransmission to {}:{} failure (max retries:{})",
                                send_count + 1, chip_log_value_exchange(ec), session_logging_id, message_counter, session_type, fabric_index,
                                destination, CHIP_CONFIG_RMP_DEFAULT_MAX_RETRANS);
                        });

                        notify_message_send_analytics_with_entry(analytics_delegate.as_ref(), entry, &session, EventType::Kfailed);

                        // If the exchange is expecting a response, it will handle sending
                        // this notification once it detects that it has not gotten a
                        // response.  Otherwise, we need to do it.
                        if !entry.ec.with(|ec: &ExchangeContext| ec.is_response_expected()).is_ok_and(|b| b) {
                            let _ = session.with_mut(|ss: &mut SecureSession| {
                                if ss.is_case_session() {
                                    ss.mark_as_defunct();
                                }
                            });
                            let _ = session.notify_session_hang();
                        }

                        // Do not StartTimer, we will schedule the timer at the end of the timer handler.
                        return EntryAction::Release;
                    }

                    entry.send_count += 1;
                    let ec = entry.ec.with(|ec: &ExchangeContext| chip_log_value_exchange(ec)).unwrap_or("".into());
                    chip_log_progress!(ExchangeManager,
                        "<<{} [E:{} S:{} M:{}] ({}) Msg Retransmission to {}:{}",
                        entry.send_count, ec, session_logging_id, message_counter, session_type, fabric_index, destination);
                    matter_log_metric!(tracing::KMETRIC_DEVICE_RMP_RETRY_COUNT, entry.send_count);
                    return EntryAction::Send;
                }) 
            }; // op
            match op {
                Ok(action) => {
                    match action {
                        EntryAction::Release => {
                            self.m_retrans_table.release_at_index(i);
                        },
                        EntryAction::Send => {
                            let _ = self.send_from_retrans_table(i);
                        },
                        EntryAction::Noop => {}
                    }
                },

                _ => {
                },
            }
        }

        self.tickless_debug_dump_retrans_table("ReliableMessageMgr::ExecuteActions Dumping mRetransTable entries after processing");
    }

    pub fn shutdown(&mut self) {
        self.stop_timer();

        // Clear the retransmit table
        self.m_retrans_table.release_all();

        self.m_system_layer = None;
    }

    /*
     *  Iterate through active exchange contexts and retrans table entries. Clear the entry matching
     *  the specified ExchangeContext and the message ID from the retransmision table.
     */
    pub fn check_and_rem_retrans_table<Context: ReliableMessageContext>(&mut self, _rc: &mut Context, _ack_message_counter: u32) -> bool {
        false
    }

    /*
     * Iterate through active exchange contexts and retrans table entries.
     * Determine how many ReliableMessageProtocol ticks we need to sleep before we
     * need to physically wake the CPU to perform an action.  Set a timer to go off
     * when we next need to wake the system.
     *
     */
    pub fn start_timer(&mut self) { }

    pub fn stop_timer(&mut self) {
        if let Some(mut ptr) = self.m_system_layer {
            unsafe {
                ptr.as_mut().cancel_timer(timeout, self as * const Self as TimerCallbackContext);
            }
        }
    }

    /*
     *  Clear entries matching a specified ExchangeContext.
     *
     */
    pub fn clear_retrans_table(&mut self, rc: &impl ReliableMessageContext) {
        self.m_retrans_table.release_at(rc);
    }

    pub fn get_backoff(base_interval: Duration, send_count: u8, compute_max_possible: bool) -> Duration {
        // See section "4.11.8. Parameters and Constants" for the parameters below:
        // MRP_BACKOFF_JITTER = 0.25
        const MRP_BACKOFF_JITTER_BASE: u32 = 1024;
        // MRP_BACKOFF_MARGIN = 1.1
        const MRP_BACKOFF_MARGIN_NUMERATOR: u32 = 1127;
        const MRP_BACKOFF_MARGIN_DENOMINATOR: u32 = 1024;
        // MRP_BACKOFF_BASE = 1.6
        const MRP_BACKOFF_BASE_NUMERATOR: u32 = 16;
        const MRP_BACKOFF_BASE_DENOMINATOR: u32 = 10;
        const MRP_BACKOFF_THRESHOLD: i32 = 1;

        // Implement `i = MRP_BACKOFF_MARGIN * i` from section "4.12.2.1. Retransmissions", where:
        //   i == interval
        let mut interval = base_interval;

        interval = interval.saturating_mul(MRP_BACKOFF_MARGIN_NUMERATOR);

        // since DENOMINATOR is never 0, just unwrap()
        chip_static_assert!(MRP_BACKOFF_MARGIN_DENOMINATOR != 0);
        interval = interval.checked_div(MRP_BACKOFF_MARGIN_DENOMINATOR).unwrap();

        // Implement:
        //   mrpBackoffTime = i * MRP_BACKOFF_BASE^(max(0,n-MRP_BACKOFF_THRESHOLD)) * (1.0 + random(0,1) * MRP_BACKOFF_JITTER)
        // from section "4.12.2.1. Retransmissions", where:
        //   i == interval
        //   n == sendCount
        
        // 1. Calculate exponent `max(0,n−MRP_BACKOFF_THRESHOLD)`
        let exponent = {
            let mut exp = (send_count as i32) - MRP_BACKOFF_THRESHOLD;
            if exp < 0 {
                exp = 0; // Enforece floor
            }
            if exp > 4 {
                exp = 4; // Enforce reasonable maximum after 5 tries
            }

            exp
        };

        // 2. Calculate `mrpBackoffTime = i * MRP_BACKOFF_BASE^(max(0,n-MRP_BACKOFF_THRESHOLD))`
        let mut backoff_num: u32 = 1;
        let mut backoff_denom: u32 = 1;

        for _ in 0..exponent {
            backoff_num *= MRP_BACKOFF_BASE_NUMERATOR;
            backoff_denom *= MRP_BACKOFF_BASE_DENOMINATOR;
        }

        // since exponent is in the rang (0..4), backoff_denom will neven be 0.
        let mut mrp_backoff_time = interval.saturating_mul(backoff_num).checked_div(backoff_denom).unwrap();

        // 3. Calculate `mrpBackoffTime *= (1.0 + random(0,1) * MRP_BACKOFF_JITTER)`
        let jitter: u32 = {
            let rand = if compute_max_possible {
                u8::MAX
            } else {
                crate::chip::crypto::get_rand_u8()
            };

            MRP_BACKOFF_JITTER_BASE + rand as u32
        };

        chip_static_assert!(MRP_BACKOFF_JITTER_BASE != 0);
        mrp_backoff_time = mrp_backoff_time.saturating_mul(jitter).checked_div(MRP_BACKOFF_JITTER_BASE).unwrap().saturating_add(ADDITIONAL_MRP_BACKOFF_TIME);

        mrp_backoff_time
    }

    pub fn shared(&self) -> SharedReliableMessageMgr {
        NonNull::from_ref(self)
    }

    fn tickless_debug_dump_retrans_table(&self, log: &str) {
        #[cfg(feature="rmp_tickless_debug")]
        {
            chip_log_detail!(ExchangeManager, "{}", log);

            self.m_retrans_table.for_each_active_entry_const(|entry: &RetransTableEntry| {
                if entry.ec.with(|ec: &ExchangeContext| {
                    chip_log_detail!(ExchangeManager,
                        "EC: {} MessageCounter: {} NextRetransTimeCtr: {:#X}",
                        chip_log_value_exchange(ec), entry.retained_buf.get_message_counter(), entry.next_retrans_time.as_millis()
                    );
                }).is_ok() {
                    Loop::Continue
                } else {
                    Loop::Break
                }
            });
        }
    }

    fn calculate_next_retrans_time(entry: &mut EntryHandle) {
        let base_timeout;
        let Ok(ec_handle) = entry.with(|entry: &RetransTableEntry| entry.ec.clone()) else {
            chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannnot get ec handle");
            return;
        };
        let Ok(session_handle) = ec_handle.with(|ec: &ExchangeContext| ec.get_session_handle()) else {
            chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannnot get sesson handle");
            return;
        };

        // Check if we have received at least one application-level message
        if ec_handle.with(|ec: &ExchangeContext| ec.has_received_at_least_one_message()).is_ok_and(|b| b) {
            // If we have received at least one message, assume peer is active and use ActiveRetransTimeout
            base_timeout = session_handle.with(|s: &Session| s.get_remote_mrp_config().m_active_retrans_timeout).unwrap_or(Timeout::from_secs(0));
        } else {
            // If we haven't received at least one message
            // Choose active/idle timeout from PeerActiveMode of session per 4.11.2.1. Retransmissions.
            base_timeout = session_handle.with(|s: &Session| s.get_mrp_base_timeout()).unwrap_or(Timeout::from_secs(0));
        }

        //let backoff = Self::get_backoff(base_timeout, entry.send_count, false);
        //entry.next_retrans_time = system_clock::get_monotonic_timestamp().saturating_add(backoff);
        let Ok(backoff) = entry.with_mut(|entry: &mut RetransTableEntry| { 
            let backoff = Self::get_backoff(base_timeout, entry.send_count, false);
            entry.next_retrans_time = system_clock::get_monotonic_timestamp().saturating_add(backoff);

            backoff
        })
        else {
            chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannnot get entry handle");
            return;
        };
        #[cfg(feature="chip_progress_logging")]
        {
            use crate::chip::chip_lib::support::default_string::DefaultString;
            use core::fmt::Write;

            let Ok((config, session_id_for_logging, session_type)) = session_handle.with(|s: &Session| 
                (s.get_remote_mrp_config().clone(), s.session_id_for_logging(), s.get_session_type())) 
            else {
                chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannot get remote config");
                return;
            };
            let Ok((message_counter, send_count)) = entry.with(|entry: &RetransTableEntry| 
                (entry.retained_buf.get_message_counter(), entry.send_count)) 
            else {
                chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannnot get entry handle");
                return;
            };
            let Ok(fabric_index) = session_handle.with(|s: &Session|  s.get_fabric_index() ) else {
                chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannot get session fabric_index");
                return;
            };
            let mut destination = KUNDEFINED_NODE_ID;
            let mut peer_is_active = false;

            if session::SessionType::KSecure == session_type {
                let Ok((d, p)) = session_handle.with(|ss: &SecureSession| (ss.get_peer_node_id(), ss.is_peer_active())) else {
                    chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannot get secure session");
                    return;
                };
                destination = d;
                peer_is_active = p;
            } else if session::SessionType::KUnauthenticated == session_type {
                let Ok(p) = session_handle.with(|us: &UnauthenticatedSession| us.is_peer_active()) else {
                    chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannot get unauth session");
                    return;
                };
                peer_is_active = p;
            }
            let Ok(ec_log_value) = ec_handle.with(|ec: &ExchangeContext| chip_log_value_exchange(ec)) else {
                chip_log_error!(ExchangeManager, "calculate_next_retrans_time cannot get ec");
                return;
            };

            let mut peer_active_str = DefaultString::<6>::new();
            if peer_is_active {
                let _ = write!(&mut peer_active_str, "Active");
            } else {
                let _ = write!(&mut peer_active_str, "Idle");
            }

            chip_log_progress!(ExchangeManager, "??{} [E: {} S:{} M:{}] ({}) Msg Retransmission to {}:{:#X} scheduled for {}ms from now [State:{} II:{} AI:{} AT:{}]",
                send_count + 1, ec_log_value, session_id_for_logging, message_counter, session_type, fabric_index,
                destination, backoff.as_millis(), peer_active_str, config.m_idle_retrans_timeout.as_millis(),
                config.m_active_retrans_timeout.as_millis(), config.m_active_threshold_time.as_millis());
        }
    }

    fn clear_retrans_table_with(&mut self, entry: &EntryHandle) {
        self.m_retrans_table.release(entry);

        // Expire any virtual ticks that have expired so all wakeup sources reflect the current time
        self.start_timer();
    }

    fn clear_retrans_table_at(&mut self, index: usize) {
        self.m_retrans_table.release_at_index(index);

        // Expire any virtual ticks that have expired so all wakeup sources reflect the current time
        self.start_timer();
    }

    //fn send_from_retrans_table(&self, session_update_delegate: Option<&mut SessionUpdateDelegate>, entry: &mut EntryHandle) -> ChipErrorResult {
    fn send_from_retrans_table(&mut self, index: usize) -> ChipErrorResult {
        let session_update_delegate = self.m_session_update_delegate.as_mut();
        let Some(entry) = self.m_retrans_table.m_entries[index].as_mut() else {
            return Err(chip_error_internal!());
        };
        let result = {
            let Ok(exchange_handle) = entry.with(|e: &RetransTableEntry| e.ec.clone()) else {
                return Err(chip_error_incorrect_state!());
            };

            let Ok(Some(session_handle)) = exchange_handle.with(|ec: &ExchangeContext| {
                if !ec.has_session_handle() {
                    // Using same error message for all errors to reduce code size.
                    if entry.with(|entry: &RetransTableEntry| {
                        chip_log_error!(ExchangeManager,
                            "Crit-err {} when sending CHIP MessageCounter:{} on exchange {}, send tries {}",
                            chip_error_incorrect_state!(), entry.retained_buf.get_message_counter(),
                            chip_log_value_exchange(ec), entry.send_count);
                    }).is_err(){
                        chip_log_error!(ExchangeManager, "cannot get retrans entry in send_from_retrans_table");
                    }
                    // Keep this comment to show the original design
                    //self.clear_retrans_table_with(entry);
                    return None;
                }

                Some(ec.get_session_handle())
            }) else {
                return Err(chip_error_incorrect_state!());
            };

            let exchange_mgr = {
                if let Ok(Some(ec_mgr_ptr)) = exchange_handle.with(|ec: &ExchangeContext| ec.get_exchange_mgr()) {
                    unsafe { ec_mgr_ptr.as_ref() }
                } else {
                    chip_log_error!(ExchangeManager, "cannot get ec mgr in send_from_retrans_table");
                    return Err(chip_error_incorrect_state!());
                }
            };

            let Some(session_mgr) = exchange_mgr.get_session_manager() else {
                chip_log_error!(ExchangeManager, "cannot get sesion mgr in send_from_retrans_table");
                return Err(chip_error_incorrect_state!());
            };

            match entry.with(|entry: &RetransTableEntry| {
                session_mgr.send_prepared_message(&session_handle, &entry.retained_buf)
            }) {
                Ok(Ok(())) => {
                    let _ = Self::calculate_next_retrans_time(entry);
                    notify_message_send_analytics_with_entry_handle(self.m_analytics_delegate.as_ref(), entry, &session_handle, EventType::Kretransmission);
                    #[cfg(feature="chip_config_resolve_peer_on_first_transmit_failure")]
                    {
                        // After the first failure notify session manager to refresh device data
                        if entry.with(|entry: &RetransTableEntry| entry.send_count).is_ok_and(|c| c == 1) &&
                            let Some(delegate) = session_update_delegate &&
                                session_handle.with(|ss: &SecureSession| {
                                    if ss.is_case_session() {
                                        delegate.update_peer_address(ss.get_peer());
                                        true
                                    } else {
                                        false
                                    }
                                }).is_ok_and(|b| b)
                        {
                            chip_log_detail!(ExchangeManager, "Notify session manager to update peer address");
                        }
                    }
                    chip_ok!()
                },
                Ok(Err(e)) => {
                    // Remove from table
                    // Using same error message for all errors to reduce code size.
                    if entry.with(|entry: &RetransTableEntry| {
                        let ec = exchange_handle.with(|ec: &ExchangeContext| chip_log_value_exchange(ec)).unwrap_or("".into());
                        chip_log_error!(ExchangeManager,
                            "Crit-err {} when sending CHIP MessageCounter:{} on exchange {}, send tries {}",
                            chip_error_incorrect_state!(), entry.retained_buf.get_message_counter(),
                            ec, entry.send_count);
                    }).is_err(){
                        chip_log_error!(ExchangeManager, "cannot get retrans entry in send_from_retrans_table");
                    }
                    // Keep this comment to show the original design
                    //self.clear_retrans_table_with(entry);

                    Err(e)
                }
                Err(_e) => {
                    Err(chip_error_internal!())
                }
            }
        }; // result
        if result.is_err() {
            self.clear_retrans_table_at(index);
        }

        result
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
            transport::{
                secure_session,
                session_mgr::tests::prelude::*,
                session::SessionHandle,
                secure_session_table::SecureSessionTable,
            },
            messaging::{
                exchange_context::{
                    shared::{new_exchange_context_alloactor, Alloactor as ECAllactor, try_new_handle_with},
                    ExchangeContext, Access, ExchangeContextTrait, ExchangeContextHandle, ExchangeSessionHolder,
                },
                exchange_mgr::ExchangeManager,
                reliable_message_protocol_config::{ReliableMessageProtocolConfig, CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE},
            },
        },
    };
    use core::ptr::{NonNull, addr_of_mut, addr_of};

    struct TestContext<'a> {
        pub rs: Resource<'a>,
        pub ec_alloactor: ECAllactor,
        pub ec_mgr: ExchangeManager,
    }

    impl TestContext<'static> {
        pub fn setup(ec_close: bool) -> (Self, ExchangeContextHandle) {
            let mut ctx = Self {
                rs: setup().unwrap(),
                ec_alloactor: new_exchange_context_alloactor(),
                ec_mgr: ExchangeManager::new(),
            };

            // create a session
            let config = ReliableMessageProtocolConfig::new();
            let ss_result = ctx.rs.sm.get_secure_sessions().create_new_secure_session_for_test(
                secure_session::Type::Kcase, 
                TEST_SESSION_ID,
                TEST_NODE_ID,
                TEST_NODE_ID + 1,
                CATValues::new(),
                TEST_SESSION_ID + 1,
                TEST_FABRIC_INDEX,
                &config,
                );
            assert!(ss_result.is_some());
            let ss = ss_result.unwrap();
            let session_handle = SessionHandle::new_with(&ss);

            // create a Exchange Context
            let id = 1u16;
            let _ = ctx.ec_mgr.init(Some(NonNull::from_ref(&ctx.rs.sm)));
            let ec_handle = try_new_handle_with(addr_of_mut!(ctx.ec_alloactor), Some(NonNull::from_ref(&ctx.ec_mgr)), 
                id, session_handle, false, None, false);
            assert!(ec_handle.is_ok());
            let mut ec_handle = ec_handle.unwrap();
            if ec_close {
                let _ = ec_handle.with_mut(|ec: &mut ExchangeContext| ec.close());
            }

            (ctx, ec_handle)
        }

        pub fn setup_and_close_ec() -> (Self, ExchangeContextHandle) {
            Self::setup(true)
        }

        pub fn setup_and_open_ec() -> (Self, ExchangeContextHandle) {
            Self::setup(false)
        }
    }

    macro_rules! setup{
        ($ctx:ident, $ec_handle:ident, $ec_close:expr) => {
            let mut $ctx = TestContext {
                rs: setup().unwrap(),
                ec_alloactor: new_exchange_context_alloactor(),
                ec_mgr: ExchangeManager::new(),
            };

            #[allow(unused_mut)]
            let mut $ec_handle = {
                // create a session
                let config = ReliableMessageProtocolConfig::new();
                let ss = $ctx
                    .rs
                    .sm
                    .get_secure_sessions()
                    .create_new_secure_session_for_test(
                        secure_session::Type::Kcase,
                        TEST_SESSION_ID,
                        TEST_NODE_ID,
                        TEST_NODE_ID + 1,
                        CATValues::new(),
                        TEST_SESSION_ID + 1,
                        TEST_FABRIC_INDEX,
                        &config,
                    );
                assert!(ss.is_some());
                let ss = ss.unwrap();
                let session_handle = SessionHandle::new_with(&ss);

                // create an Exchange Context
                let id = 1u16;
                let _ = $ctx.ec_mgr.init(Some(NonNull::from_ref(&$ctx.rs.sm)));
                let ec_handle = try_new_handle_with(
                    addr_of_mut!($ctx.ec_alloactor),
                    Some(NonNull::from_ref(&$ctx.ec_mgr)),
                    id,
                    session_handle,
                    false,
                    None,
                    false,
                );
                assert!(ec_handle.is_ok());
                let mut ec_handle = ec_handle.unwrap();
                if $ec_close {
                    let _ = ec_handle.with_mut(|ec: &mut ExchangeContext| ec.close());
                }
                ec_handle
            };
        };
    }

    macro_rules! setup_exchange_open {
        ($ctx:ident, $ec_handle:ident) => {
            setup!($ctx, $ec_handle, false);
        };
    }

    macro_rules! setup_exchange_closed {
        ($ctx:ident, $ec_handle:ident) => {
            setup!($ctx, $ec_handle, true);
        };
    }

    #[test]
    fn backoff_time_base_case() {
        assert!(
            Duration::from_micros(2375).abs_diff(
                ReliableMessageMgr::get_backoff(Duration::from_millis(1), 0, true)).as_millis() < 5);
        assert!(
            Duration::from_micros(2375).abs_diff(
                ReliableMessageMgr::get_backoff(Duration::from_millis(1), 1, true)).as_millis() < 5);
        assert!(
            Duration::from_micros(6632).abs_diff(
                ReliableMessageMgr::get_backoff(Duration::from_millis(1), 4, true)).as_millis() < 5);
        assert!(
            Duration::from_micros(6632).abs_diff(
                ReliableMessageMgr::get_backoff(Duration::from_millis(1), 5, true)).as_millis() < 5);
        assert!(
            Duration::from_micros(3750).abs_diff(
                ReliableMessageMgr::get_backoff(Duration::from_millis(2), 0, true)).as_millis() < 5);
        assert!(
            Duration::from_micros(12264).abs_diff(
                ReliableMessageMgr::get_backoff(Duration::from_millis(2), 4, true)).as_millis() < 5);
    }

    mod context_pool {
        use super::*;
        use super::super::*;

        #[test]
        fn empty_pool() {
            let pool = ExchangeContexetPool::new();

            assert_eq!(0, pool.allocated());
        }

        #[test]
        fn allocate_one() {
            let mut pool = ExchangeContexetPool::new();
            setup_exchange_closed!(_ctx, ec_handle);

            assert_eq!(0, pool.allocated());
            assert!(pool.add(ec_handle.weak()).is_ok());
            assert_eq!(1, pool.allocated());
        }

        #[test]
        fn allocate_too_much() {
            let mut pool = ExchangeContexetPool::new();
            setup_exchange_closed!(_ctx, ec_handle);

            for _ in 0..CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE {
                assert!(pool.add(ec_handle.weak()).is_ok());
            }

            assert!(!pool.add(ec_handle.weak()).is_ok());
        }

        #[test]
        fn allocate_and_release() {
            let mut pool = ExchangeContexetPool::new();
            setup_exchange_closed!(_ctx, ec_handle);

            assert_eq!(0, pool.allocated());
            assert!(pool.add(ec_handle.weak()).is_ok());
            assert_eq!(1, pool.allocated());
            pool.release(ec_handle.weak());
            assert_eq!(0, pool.allocated());
        }

        #[test]
        fn for_each() {
            let mut pool = ExchangeContexetPool::new();
            setup_exchange_closed!(_ctx, ec_handle);

            for _ in 0..CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE {
                assert!(pool.add(ec_handle.weak()).is_ok());
            }

            let mut count = 0usize;

            pool.for_each_active_object(|_handle: &mut ExchangeContext| {
                count += 1;
            });

            assert_eq!(CHIP_CONFIG_RMP_RETRANS_TABLE_SIZE, count);
        }
    } // end of mod context_pool


    #[test]
    fn send_from_retrans_table_successfully() {
        let mut mgr = ReliableMessageMgr::new();
        setup_exchange_open!(ctx, ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        // a trick to not clone session in the with_mut
        let mut session = Some(session_handle);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        assert!(ec_handle.with_mut(|ec: &mut ExchangeContext| ec.grab(session.take().unwrap())).is_ok());
        let mut ec_to_close = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let _entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");

        /*
        let mut session_update_delegate = mgr.m_session_update_delegate.clone();
        assert!(mgr.send_from_retrans_table(session_update_delegate.as_mut(), &mut entry_handle).is_ok());
        */
        assert!(mgr.send_from_retrans_table(0).is_ok());
        let _ = ec_to_close.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    #[test]
    fn send_from_retrans_table_cannot_get_entry() {
        let mut mgr = ReliableMessageMgr::new();
        //let (mut ctx, mut ec_handle) = TestContext::setup_and_open_ec();
        setup_exchange_open!(ctx, ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        // a trick to not clone session in the with_mut
        let mut session = Some(session_handle);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        assert!(ec_handle.with_mut(|ec: &mut ExchangeContext| ec.grab(session.take().unwrap())).is_ok());
        let mut ec_to_close = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");
        let entry_handle_clone = entry_handle.clone();

        let _entry_holder = entry_handle_clone.inner().try_borrow_mut();
        assert!(mgr.send_from_retrans_table(0).is_err());

        let _ = ec_to_close.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    #[test]
    fn send_from_retrans_table_cannot_get_ec() {
        let mut mgr = ReliableMessageMgr::new();
        //let (mut ctx, mut ec_handle) = TestContext::setup_and_open_ec();
        setup_exchange_open!(ctx, ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        // a trick to not clone session in the with_mut
        let mut session = Some(session_handle);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        assert!(ec_handle.with_mut(|ec: &mut ExchangeContext| ec.grab(session.take().unwrap())).is_ok());
        let ec_copy = ec_handle.clone();
        let mut ec_to_close = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let _entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");
        {
            // must drop this before calling ec.close
            let _ec_holder = ec_copy.inner().try_borrow_mut();
            assert!(mgr.send_from_retrans_table(0).is_err());
        }
        let _ = ec_to_close.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    #[test]
    fn send_from_retrans_table_no_session() {
        let mut mgr = ReliableMessageMgr::new();
        //let (mut ctx, mut ec_handle) = TestContext::setup_and_open_ec();
        setup_exchange_open!(ctx, ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        // a trick to not clone session in the with_mut
        let _session = Some(session_handle);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        let mut empty_session = Some(ExchangeSessionHolder::new());
        assert!(ec_handle.with_mut(|ec: &mut ExchangeContext| ec.set_session(empty_session.take().unwrap())).is_ok());
        let mut ec_to_close = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let _entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");

        assert!(!mgr.send_from_retrans_table(0).is_ok());
        let _ = ec_to_close.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    #[test]
    fn send_from_retrans_table_no_ec_mgr() {
        let mut mgr = ReliableMessageMgr::new();
        //let (mut ctx, _) = TestContext::setup_and_close_ec();
        setup_exchange_closed!(ctx, _ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        // create a Exchange Context without mgr
        let id = 1u16;
        let ec_handle = try_new_handle_with(addr_of_mut!(ctx.ec_alloactor), None, 
            id, session_handle, false, None, false);
        assert!(ec_handle.is_ok());
        let ec_handle = ec_handle.unwrap();
        let mut ec_copy = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let _entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");

        assert!(!mgr.send_from_retrans_table(0).is_ok());
        let _ = ec_copy.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    #[test]
    fn send_from_retrans_table_no_session_mgr() {
        let mut mgr = ReliableMessageMgr::new();

        setup_exchange_open!(ctx, ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        // a trick to not clone session in the with_mut
        let mut session = Some(session_handle);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        assert!(ec_handle.with_mut(|ec: &mut ExchangeContext| ec.grab(session.take().unwrap())).is_ok());
        let mut ec_to_close = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let _entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");

        let _ = ctx.ec_mgr.init(None);

        assert!(!mgr.send_from_retrans_table(0).is_ok());
        let _ = ec_to_close.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    #[test]
    fn send_from_retrans_table_send_failed() {
        use crate::chip::{
            chip_lib::support::fault_injection::fault_injection::Manager,
            inet::inet_fault_injection::{get_manager, InetFaultInjectionID},
        };

        let mut mgr = ReliableMessageMgr::new();
        setup_exchange_open!(ctx, ec_handle);

        let (session_handle, msg) = prepare_secure_message(&mut ctx.rs);
        // a trick to not clone session in the with_mut
        let mut session = Some(session_handle);
        assert!(msg.is_ok());
        let msg = msg.unwrap();

        assert!(ec_handle.with_mut(|ec: &mut ExchangeContext| ec.grab(session.take().unwrap())).is_ok());
        let mut ec_to_close = ec_handle.clone();

        let mut entry = RetransTableEntry::new(ec_handle);
        entry.retained_buf = msg;

        let _entry_handle = mgr.m_retrans_table.create(entry).expect("cannot create entry");

        let _ = get_manager().fail_at_fault(InetFaultInjectionID::KFaultSend.into(), 0, 1);

        assert!(!mgr.send_from_retrans_table(0).is_ok());
        let _ = ec_to_close.with_mut(|ec: &mut ExchangeContext| ec.close());
    }

    mod execute_actions_tests {
        use super::*;
        use super::super::*;
        use crate::{
            chip::{
                messaging::{
                    exchange_message_dispatch::{TesterExchangeMessageDispatch, ExchangeMessageDispatchHandle},
                    exchange_delegate::{ExchangeDelegate, ExchangeDelegateTrait},
                },
                transport::{
                    raw::{
                        message_header::PayloadHeader,
                    },
                    session::{
                        SharedSession,
                    },
                    session_mgr::SessionManagerTrait,
                },
                protocols,
                system::{
                    system_layer::{Layer, TimerCallbackContext, TimerCompleteCallback},
                    system_packet_buffer::PacketBufferHandle,
                },
                FabricIndex, ScopedNodeId,
            },
        };

        use std::{
            rc::Rc,
            cell::RefCell,
        };

        use core::ptr::null_mut;
        use core::sync::atomic::{Ordering, AtomicUsize, AtomicU8, AtomicU32};

        macro_rules! setup_ec_delegate{
            ($delegate:ident, $dispatch:ident) => {
                static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);
                static TIMEOUT_CALLS: AtomicUsize = AtomicUsize::new(0);
                static MESSAGE_TYPE: AtomicU8 = AtomicU8::new(0);
                static ACK_COUNTER: AtomicU32 = AtomicU32::new(0);
                let $delegate = MockDelegate::new(&CLOSE_CALLS, &TIMEOUT_CALLS, &MESSAGE_TYPE, Some(&ACK_COUNTER), $dispatch.clone());
            };
        }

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
            pub msg_type: u8,
        }

        impl TestDispatch {
            pub const fn new() -> Self {
                Self {
                    len: 0,
                    exchange_id: 0,
                    first: None,
                    is_ok: true,
                    is_reliable_trans_requested: false,
                    msg_type: 0,
                }
            }
        }

        impl TesterExchangeMessageDispatch for TestDispatch {
            fn send_message(&mut self, _session_manager: &mut dyn SessionManagerTrait, _session: &SessionHandle, exchange_id: u16,
                _is_initiator: bool, _eliable_message_context: &mut dyn ReliableMessageContext, is_reliable_transmission: bool,
                _rotocol: protocols::Id, msg_type: u8, message: PacketBufferHandle) -> ChipErrorResult
            {
                self.len = message.data_len() as _;
                self.exchange_id = exchange_id;
                self.first = message.as_slice().get(0).copied();
                self.is_reliable_trans_requested = is_reliable_transmission;
                self.msg_type = msg_type;

                if self.is_ok {
                    return chip_ok!();
                }

                Err(chip_error_internal!())
            }
        }

        struct MockDelegate<'a> {
            pub on_exchange_closing_calls: &'a AtomicUsize,
            pub on_response_timeout_calls: &'a AtomicUsize,
            pub message_type: &'a AtomicU8,
            pub ack_counter: Option<&'a AtomicU32>,
            pub dispatch: Rc<RefCell<TestDispatch>>,
        }

        impl<'a> MockDelegate<'a> {
            pub const fn new(on_exchange_closing_calls: &'a AtomicUsize, on_response_timeout_calls: &'a AtomicUsize,
                message_type: &'a AtomicU8, ack_counter: Option<&'a AtomicU32>, dispatch: Rc<RefCell<TestDispatch>>) -> Self {
                Self {
                    on_exchange_closing_calls,
                    on_response_timeout_calls,
                    message_type,
                    ack_counter,
                    dispatch,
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
                ExchangeMessageDispatchHandle::new_tester_dispatch(self.dispatch.clone())
            }
        }

        #[test]
        fn execute_actions_send_standalone_ack_successfully() {
            let mut mgr = ReliableMessageMgr::new();
            setup_exchange_open!(ctx, ec_handle);

            let session_handle = ec_handle.with(|ec: &ExchangeContext| ec.get_session_handle()).expect("must have a session handle");

            // test message dispatch
            let mut dispatch = Rc::new(RefCell::new(TestDispatch::new()));

            // delegate
            setup_ec_delegate!(delegate, dispatch);

            let test_exchange_id = 0x2u16;

            // new ec with test dispatch
            let mut test_ec_handle = try_new_handle_with(
                addr_of_mut!(ctx.ec_alloactor),
                Some(NonNull::from_ref(&ctx.ec_mgr)),
                test_exchange_id,
                session_handle,
                false,
                Some(ExchangeDelegate::new_test(delegate)),
                false,
            ).expect("test ec handle must have enough memory space");

            // setup to ensure ec would send ack
            assert!(test_ec_handle.with_mut(|ec: &mut ExchangeContext| {
                ec.set_ack_pending(true);
                // must <= now
                ec.base_mut().m_next_ack_time = crate::chip::system::system_clock::get_monotonic_timestamp();
            }).is_ok());

            assert!(mgr.m_context_pool.add(test_ec_handle.weak()).is_ok());
            mgr.execute_actions();

            // must be ack
            assert!(dispatch.try_borrow().is_ok_and(|d| d.exchange_id == test_exchange_id && 
                    d.msg_type == protocols::secure_channel::MsgType::StandaloneAck.into()));
            
            let _ = ec_handle.with_mut(|ec: &mut ExchangeContext| ec.close());
            let _ = test_ec_handle.with_mut(|ec: &mut ExchangeContext| ec.close());
        }
    } // end of execute_actions_tests
} // end of tests
