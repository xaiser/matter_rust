use crate::{
    chip::{
        chip_lib::{
            core::{
                chip_config::CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS,
            },
        },
        messaging::{
            reliable_message_context::ReliableMessageContext,
            exchange_context::{
                ExchangeContext, ExchangeContextHandle as ExchangeHandle, Access, WeakExchangeContextHandle,
                ExchangeContextTrait,
            },
        },
        transport::{
            session_mgr::{
                EncryptedPacketBufferHandle,
            },
        },
        system::{
            system_clock::{
                Timestamp,
            },
        },
    },
    chip_static_assert,

    chip_internal_log,
    chip_internal_log_impl,
    chip_log_error,
};

use core::time::Duration;
use core::ptr::NonNull;
use core::str::FromStr;

// TODO: make this config-able
static ADDITIONAL_MRP_BACKOFF_TIME: Duration = Duration::from_millis(1);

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
}

pub(super) struct ExchangeContexetPool {
    pub(super) inner: [Option<WeakExchangeContextHandle>; CHIP_CONFIG_MAX_EXCHANGE_CONTEXTS],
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

    pub fn for_each_active_object<F>(&mut self, mut f: F)
        where
            F: FnOnce(&mut ExchangeContext) + FnMut(&mut ExchangeContext)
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
}

impl Drop for RetransTableEntry {
    fn drop(&mut self) {
        let _ = self.ec.with_mut(|ec: &mut ExchangeContext| {
            ec.set_waiting_for_ack(false)
        });
    }
}

pub struct ReliableMessageMgr {
    m_context_pool: ExchangeContexetPool,
}

pub type SharedReliableMessageMgr = NonNull<ReliableMessageMgr>;

impl ReliableMessageMgr {
    pub const fn new() -> Self {
        Self {
            m_context_pool: ExchangeContexetPool::new(),
        }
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

    /*
     *  Clear entries matching a specified ExchangeContext.
     *
     *
     */
    pub fn clear_retrans_table(&mut self, _rc: &impl ReliableMessageContext) {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
} // end of tests
