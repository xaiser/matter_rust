use crate::{
    chip::{
        system::{
            system_clock::Milliseconds64,
        },
        NodeId, FabricIndex,
    },
};

macro_rules! call_on_all_variants {
    ($self:expr, $method:ident $(, $args:expr)*) => {
        match $self {
            ReliableMessageAnalyticsDelegate::Stub(s) => s.$method($($args),*),
        }
    };
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionType {
    KestablishedCase,
    // Initially, we are starting with only one session type, but we are considering the future when we expand to allow
    // other session types, such as establishing a CASE session.
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum EventType {
    // Event associated with first time this specific message is sent.
    KinitialSend,
    // Event associated with re-transmitting a message that was previously sent but not acknowledged.
    Kretransmission,
    // Event associated with receiving an acknowledgement of a previously sent message.
    Kacknowledged,
    // Event associated with transmission of a message that failed to be acknowledged.
    Kfailed,
}

#[derive(Debug)]
pub struct TransmitEvent {
    // When the session has a peer node ID, this will be a value other than kUndefinedNodeId.
    pub node_id: NodeId,
    // When the session has a fabric index, this will be a value other than kUndefinedFabricIndex.
    pub fabric_index: FabricIndex,
    // Session type of session the message involved is being sent on.
    pub session_type: SessionType,
    // The transmit event type.
    pub event_type: EventType,
    // The outgoing message counter associated with the event. If there is no outgoing message counter
    // this value will be 0.
    pub message_counter: u32,
    // If the eventType is kRetransmission, this value will be populated with the number of the
    // retransmission attempt. A value of 1 indicates the first retransmission (i.e. the second
    // transmission of the message). This value should never be 0.
    pub retransmission_count: Option<u8>,
    // When eventType is kAcknowledged, this will be populated with the number of milliseconds
    // that have elapsed between when the initial message was sent and when we received
    // acknowledgment for the message.
    pub ack_latency_ms: Option<Milliseconds64>,
}

pub trait ReliableMessageAnalyticsDelegateTrait {
    fn on_transmit_event(&self, event: &TransmitEvent);
}

// TODO: remove this once we have the implementation
#[derive(Clone)]
pub struct Stub;

impl ReliableMessageAnalyticsDelegateTrait for Stub {
    fn on_transmit_event(&self, _event: &TransmitEvent) {}
}

#[derive(Clone)]
pub enum ReliableMessageAnalyticsDelegate {
    Stub(Stub),
}

impl ReliableMessageAnalyticsDelegateTrait for ReliableMessageAnalyticsDelegate {
    fn on_transmit_event(&self, event: &TransmitEvent) {
        call_on_all_variants!(self, on_transmit_event, event)
    }
}
