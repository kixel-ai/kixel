use tokio::sync::mpsc;

/// Forwards what this thread's UDP proxies warn of. Nothing else tells a test that
/// they refused or dropped a datagram.
pub(crate) struct UdpWarnings(mpsc::UnboundedSender<String>);

impl UdpWarnings {
    /// Collect the warnings of every proxy on this thread while the guards live.
    pub(crate) fn collect() -> (
        (tracing::subscriber::DefaultGuard, tracing::Dispatch),
        mpsc::UnboundedReceiver<String>,
    ) {
        let (send, receive) = mpsc::unbounded_channel();
        // With one subscriber alive, tracing asks only the thread that first logs
        // a line whether anyone wants it. A spare one has it ask all of them.
        let spare = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let guard = tracing::subscriber::set_default(Self(send));
        ((guard, spare), receive)
    }
}

impl tracing::Subscriber for UdpWarnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "kixel::udp" && *metadata.level() == tracing::Level::WARN
    }

    fn event(&self, event: &tracing::Event<'_>) {
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 += &format!("{field}={value:?} ");
            }
        }
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        let _ = self.0.send(fields.0);
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}
