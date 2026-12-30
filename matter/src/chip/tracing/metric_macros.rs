#[macro_export]
macro_rules! internal_matter_log_metric {
    // Wrapper macro that accepts metric key and logs and instant event
    ($key: expr) => {
        let internal_metric_event_from_macro = crate::chip::tracing::metric_event::MetricEvent::new(
            crate::chip::tracing::metric_event::Type::KinstantEvent, $key);
        crate::chip::tracing::internal::log_metric_event(internal_metric_event_from_macro);
    };
    // Wrapper macro that accepts metric type and key and logs an event corresponding to the type
    ($event_type: expr, $key: expr) => {
        let internal_metric_event_from_macro = crate::chip::tracing::metric_event::MetricEvent::new(
            $event_type, $key);
        crate::chip::tracing::internal::log_metric_event(internal_metric_event_from_macro);
    };
    // Wrapper macro that accepts metric type, key and value and logs the corresponding event
    ($event_type: expr, $key: expr, $value: expr) => {
        let internal_metric_event_from_macro = crate::chip::tracing::metric_event::MetricEvent::new_with(
            $event_type, $key, $value);
        crate::chip::tracing::internal::log_metric_event(internal_metric_event_from_macro);
    };
}

#[macro_export]
macro_rules! matter_log_metric {
    ($key: expr $(, $value: expr)*) => {
        crate::internal_matter_log_metric!(crate::chip::tracing::metric_event::Type::KinstantEvent, $key $(, $value)*);
    };
}
