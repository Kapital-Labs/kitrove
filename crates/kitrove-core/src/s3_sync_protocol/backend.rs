//! The offline protocol implemented through the existing sealed backend contract.
//! The containing module is compiled only for tests until an actual transport qualifies.

use std::cell::{Ref, RefCell, RefMut};

use crate::{
    BackendError, SyncBackend, SyncBackendApply, SyncBackendRead, VerifiedRemoteHistory,
    sync_backend::sealed::Sealed,
};

use super::*;

pub(super) struct ProtocolBackend<T: ControlTransport> {
    namespace: Namespace,
    transport: RefCell<T>,
}

impl<T: ControlTransport> ProtocolBackend<T> {
    pub(super) fn new(namespace: Namespace, transport: T) -> Self {
        Self {
            namespace,
            transport: RefCell::new(transport),
        }
    }

    pub(super) fn remote_key(&self) -> &RemoteKey {
        &self.namespace.remote_key
    }
}

impl<T: ControlTransport> Sealed for ProtocolBackend<T> {}

pub(super) struct ProtocolRead<'a, T: ControlTransport> {
    namespace: &'a Namespace,
    transport: Ref<'a, T>,
}

pub(super) struct ProtocolApply<'a, T: ControlTransport> {
    namespace: &'a Namespace,
    transport: RefMut<'a, T>,
}

impl<T: ControlTransport> SyncBackend for ProtocolBackend<T> {
    type ReadSession<'a>
        = ProtocolRead<'a, T>
    where
        Self: 'a;
    type ApplySession<'a>
        = ProtocolApply<'a, T>
    where
        Self: 'a;

    fn inspect(&self, limits: SyncLimits) -> std::result::Result<RemoteSnapshot, BackendError> {
        self.begin_read(limits)?.inspect(limits)
    }

    fn fetch_object(
        &self,
        descriptor: &ObjectDescriptor,
        limits: SyncLimits,
    ) -> std::result::Result<VerifiedObjectEnvelope, BackendError> {
        self.begin_read(limits)?.fetch_object(descriptor, limits)
    }

    fn begin_read(
        &self,
        limits: SyncLimits,
    ) -> std::result::Result<Self::ReadSession<'_>, BackendError> {
        let transport = self.transport.try_borrow().map_err(|_| busy())?;
        transport.begin_operation(limits).map_err(map_error)?;
        Ok(ProtocolRead {
            namespace: &self.namespace,
            transport,
        })
    }

    fn begin_apply(
        &self,
        limits: SyncLimits,
    ) -> std::result::Result<Self::ApplySession<'_>, BackendError> {
        let transport = self.transport.try_borrow_mut().map_err(|_| busy())?;
        transport.begin_operation(limits).map_err(map_error)?;
        Ok(ProtocolApply {
            namespace: &self.namespace,
            transport,
        })
    }
}

impl<T: ControlTransport> Drop for ProtocolRead<'_, T> {
    fn drop(&mut self) {
        self.transport.end_operation();
    }
}

impl<T: ControlTransport> Drop for ProtocolApply<'_, T> {
    fn drop(&mut self) {
        self.transport.end_operation();
    }
}

impl<T: ControlTransport> SyncBackendRead for ProtocolRead<'_, T> {
    fn inspect(&mut self, limits: SyncLimits) -> std::result::Result<RemoteSnapshot, BackendError> {
        inspect(self.namespace, &*self.transport, limits)
            .map(|selected| selected.remote)
            .map_err(map_error)
    }

    fn inspect_history(
        &mut self,
        limits: SyncLimits,
    ) -> std::result::Result<VerifiedRemoteHistory, BackendError> {
        let selected = inspect(self.namespace, &*self.transport, limits).map_err(map_error)?;
        let entries = selected
            .history
            .iter()
            .map(|head| {
                let snapshot = selected
                    .snapshots
                    .get(&head.record.snapshot_digest)
                    .ok_or_else(|| map_error(Refusal::Missing))?;
                Ok((revision(&head.digest), Arc::clone(snapshot)))
            })
            .collect::<std::result::Result<Vec<_>, BackendError>>()?;
        VerifiedRemoteHistory::new(entries, limits).map_err(|_| map_error(Refusal::Invalid))
    }

    fn fetch_object(
        &mut self,
        descriptor: &ObjectDescriptor,
        limits: SyncLimits,
    ) -> std::result::Result<VerifiedObjectEnvelope, BackendError> {
        fetch_envelope(self.namespace, &*self.transport, descriptor, limits).map_err(map_error)
    }
}

impl<T: ControlTransport> SyncBackendApply for ProtocolApply<'_, T> {
    fn inspect(&mut self, limits: SyncLimits) -> std::result::Result<RemoteSnapshot, BackendError> {
        inspect(self.namespace, &*self.transport, limits)
            .map(|selected| selected.remote)
            .map_err(map_error)
    }

    fn fetch_object(
        &mut self,
        descriptor: &ObjectDescriptor,
        limits: SyncLimits,
    ) -> std::result::Result<VerifiedObjectEnvelope, BackendError> {
        fetch_envelope(self.namespace, &*self.transport, descriptor, limits).map_err(map_error)
    }

    fn prepare_publication(
        &mut self,
        expected: &RemoteRevision,
        publication_id: &PublicationId,
        staged: &PortableSnapshotV1,
        objects: &[VerifiedObjectEnvelope],
        limits: SyncLimits,
    ) -> std::result::Result<PublicationIntent, BackendError> {
        validate_publication_objects(staged, objects, limits).map_err(map_error)?;
        // Validate exact wire eligibility before returning a durable intent. No staging or
        // mutation happens in preparation.
        for envelope in objects {
            envelope.to_wire_v1(limits)?;
        }
        let selected = inspect(self.namespace, &*self.transport, limits).map_err(map_error)?;
        if selected.remote.revision() != expected {
            return Err(map_error(Refusal::Stale));
        }
        prepare(
            self.namespace,
            &*self.transport,
            &selected.remote,
            publication_id,
            staged,
            limits,
        )
        .map_err(map_error)
    }

    fn publish(
        &mut self,
        intent: &PublicationIntent,
        staged: &PortableSnapshotV1,
        objects: &[VerifiedObjectEnvelope],
        limits: SyncLimits,
    ) -> std::result::Result<PublicationStatus, BackendError> {
        publish(
            self.namespace,
            &mut *self.transport,
            intent,
            staged,
            objects,
            limits,
        )
        .map_err(map_error)
    }

    fn reconcile(
        &mut self,
        intent: &PublicationIntent,
        limits: SyncLimits,
    ) -> std::result::Result<PublicationStatus, BackendError> {
        reconcile(self.namespace, &*self.transport, intent, limits).map_err(map_error)
    }
}

const fn busy() -> BackendError {
    BackendError::new(
        "sync_backend.s3_session_busy",
        "conditional backend session is already in use",
    )
}

const fn map_error(error: Refusal) -> BackendError {
    match error {
        Refusal::Busy => busy(),
        Refusal::Invalid => BackendError::new(
            "sync_backend.s3_invalid",
            "remote object or control record failed verification",
        ),
        Refusal::Missing => BackendError::new(
            "sync_backend.s3_missing",
            "selected remote immutable data is missing",
        ),
        Refusal::Deleted => BackendError::new(
            "sync_backend.s3_deleted",
            "remote authority contains a delete marker",
        ),
        Refusal::Denied => BackendError::new(
            "sync_backend.s3_denied",
            "conditional backend operation was denied",
        ),
        Refusal::Stale => BackendError::new(
            "sync_backend.s3_stale",
            "remote authority changed after inspection",
        ),
        Refusal::Unverified => BackendError::new(
            "sync_backend.s3_unverified",
            "remote operation cannot be safely verified",
        ),
        Refusal::Limit => BackendError::new(
            "sync_backend.s3_limit",
            "remote operation exceeded configured bounds",
        ),
    }
}
