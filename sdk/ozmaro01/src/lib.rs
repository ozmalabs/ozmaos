//! Bounded, read-only OZMARO01 resource adapter. The host supplies the trusted
//! SHA-256 header pin; the device must provide stable positional reads.
#![forbid(unsafe_code)]

use ozmad::ozmafs_remote_origin::{OriginError, ReadOnlyObjectOrigin, MAX_ORIGIN_OBJECT_BYTES};
use ozmapack_boot::{readonly, Device, Error};
use std::os::unix::fs::FileExt;

pub struct FileDevice(pub std::fs::File);
impl Device for FileDevice {
    fn read_exact(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.0.read_exact_at(buf, offset).map_err(|_| Error::Read)
    }
}

/// Explicit host-owned object mapping. Call through OzmaFS fetch_verified_object.
pub struct Origin<'a, 'd, D> {
    pub provider: &'a Provider<'d, D>,
    pub bindings: std::collections::BTreeMap<String, (String, String, [u8; 32])>,
}
impl<D: Device> ReadOnlyObjectOrigin for Origin<'_, '_, D> {
    fn open_object(&mut self, digest: &str) -> Result<Box<dyn std::io::Read>, OriginError> {
        let (name, rep, point) = self.bindings.get(digest).ok_or(OriginError::NotFound)?;
        let mut page = [0; PAGE_SIZE];
        let r = self
            .provider
            .resolve(name, rep, Some(*point), &mut page)
            .map_err(|_| OriginError::InvalidOrigin)?;
        if r.size() > MAX_ORIGIN_OBJECT_BYTES as u64 {
            return Err(OriginError::TooLarge);
        }
        let mut out = vec![0; r.size() as usize];
        let n = self.provider.image.block_size();
        r.read_range(0, &mut out, &mut page, &mut vec![0; n], &mut vec![0; n])
            .map_err(|_| OriginError::InvalidOrigin)?;
        Ok(Box::new(std::io::Cursor::new(out)))
    }
}

pub const PAGE_SIZE: usize = 4096;

/// Host-owned allowlist. A session grant alone cannot select an arbitrary image binding.
pub struct Apertures<'a, 'd, D> {
    pub provider: &'a Provider<'d, D>,
    pub grants: std::collections::BTreeMap<(String, String, String, String), (String, [u8; 32])>,
}
use ozmad::{
    app_session::{AppSessionContext, SessionAuthority},
    broker::{self, BrokerFault, BrokerRequest, Operation, RequestHandler},
};
impl<D: Device> RequestHandler<AppSessionContext> for Apertures<'_, '_, D> {
    fn handle(
        &mut self,
        ctx: &AppSessionContext,
        req: &BrokerRequest,
    ) -> Result<serde_json::Value, BrokerFault> {
        if req.operation != Operation::OzmaFsRead {
            return Err(BrokerFault::Denied);
        }
        let payload = &req.payload.0;
        let key = payload["key"].as_str().ok_or(BrokerFault::InvalidRequest)?;
        let offset = payload["offset"]
            .as_u64()
            .ok_or(BrokerFault::InvalidRequest)?;
        let length = payload["length"]
            .as_u64()
            .filter(|n| *n <= 4096)
            .ok_or(BrokerFault::InvalidRequest)?;
        let (name, point) = self
            .grants
            .get(&(
                ctx.owner.clone(),
                ctx.session.clone(),
                ctx.app_instance.clone(),
                key.into(),
            ))
            .ok_or(BrokerFault::Denied)?;
        let mut page = [0; PAGE_SIZE];
        let r = self
            .provider
            .resolve(name, "native", Some(*point), &mut page)
            .map_err(|_| BrokerFault::NotFound)?;
        let mut data = vec![0; length as usize];
        let n = self.provider.image.block_size();
        r.read_range(
            offset,
            &mut data,
            &mut page,
            &mut vec![0; n],
            &mut vec![0; n],
        )
        .map_err(|_| BrokerFault::InvalidRequest)?;
        Ok(serde_json::json!({"bytes":data,"revision":r.revision(),"generation":point}))
    }
}
impl<D: Device> Apertures<'_, '_, D> {
    pub fn serve_one(
        &mut self,
        stream: &mut std::os::unix::net::UnixStream,
        authority: &mut SessionAuthority,
    ) -> std::io::Result<()> {
        broker::serve_one_with_timeout(stream, std::time::Duration::from_secs(5), authority, self)
    }
}

/// A resource resolved against a pinned image and generation. Fields remain
/// private so callers cannot forge an aperture for `read_range`.
pub struct PinnedResource<'i, 'd, D> {
    image: &'i readonly::Image<'d, D>,
    resource: readonly::Resource,
    generation: Option<[u8; 32]>,
}
impl<D: Device> PinnedResource<'_, '_, D> {
    pub fn size(&self) -> u64 {
        self.resource.size()
    }
    pub fn revision(&self) -> [u8; 32] {
        self.resource.revision()
    }
    pub fn generation(&self) -> Option<[u8; 32]> {
        self.generation
    }

    /// Copies exactly the requested aperture. Any provider error leaves output
    /// unspecified; consumers must discard it. Work and temporary storage are
    /// bounded by the on-disk block size (at most 64 KiB).
    pub fn read_range(
        &self,
        offset: u64,
        out: &mut [u8],
        page: &mut [u8; PAGE_SIZE],
        scratch: &mut [u8],
        block: &mut [u8],
    ) -> Result<(), Error> {
        let len = u64::try_from(out.len()).map_err(|_| Error::Invalid)?;
        let end = offset.checked_add(len).ok_or(Error::Invalid)?;
        if end > self.resource.size() {
            return Err(Error::Invalid);
        }
        if out.is_empty() {
            return Ok(());
        }
        let bs = self.image.block_size();
        if scratch.len() < bs || block.len() < bs {
            return Err(Error::Invalid);
        }
        let mut cursor = offset;
        let mut written = 0usize;
        while cursor < end {
            let index = cursor / bs as u64;
            let n = self
                .image
                .read_block(&self.resource, index, page, scratch, block)?;
            let within = (cursor % bs as u64) as usize;
            let take = ((n - within) as u64).min(end - cursor) as usize;
            if take == 0 {
                return Err(Error::Invalid);
            }
            out[written..written + take].copy_from_slice(&block[within..within + take]);
            written += take;
            cursor += take as u64;
        }
        Ok(())
    }
}

/// Opens an OZMARO01 image under the caller's trusted header digest pin.
pub struct Provider<'d, D> {
    image: readonly::Image<'d, D>,
}
impl<'d, D: Device> Provider<'d, D> {
    pub fn open(
        device: &'d D,
        trusted_header_pin: [u8; 32],
        page: &mut [u8; PAGE_SIZE],
    ) -> Result<Self, Error> {
        Ok(Self {
            image: readonly::Image::open(device, trusted_header_pin, page)?,
        })
    }
    pub fn head(&self) -> [u8; 32] {
        self.image.head()
    }
    pub fn resolve<'i>(
        &'i self,
        name: &str,
        representation: &str,
        generation: Option<[u8; 32]>,
        page: &mut [u8; PAGE_SIZE],
    ) -> Result<PinnedResource<'i, 'd, D>, Error> {
        let resource = self.image.resolve(name, representation, generation, page)?;
        Ok(PinnedResource {
            image: &self.image,
            resource,
            generation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Failing;
    impl Device for Failing {
        fn read_exact(&self, _: u64, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::Read)
        }
    }
    #[test]
    fn rejects_untrusted_or_unreadable_header() {
        let mut page = [0; PAGE_SIZE];
        assert_eq!(
            Provider::open(&Failing, [0; 32], &mut page).err(),
            Some(Error::Read)
        );
    }
}
