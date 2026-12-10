//! Bounded, model-only media graph representation.
//!
//! This IR describes source identity, tracks, time regions and derivative
//! provenance. Its privacy labels are metadata for a policy engine; they do
//! not grant or enforce access.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MEDIA_IR_VERSION: u16 = 1;
pub const MAX_MEDIA_IR_BYTES: usize = 256 * 1024;
pub const MAX_TRACKS: usize = 32;
pub const MAX_DERIVATIVES: usize = 64;
pub const MAX_METADATA_FIELDS: usize = 64;
pub const MAX_DISPLAY_FALLBACKS: usize = 3;
pub const CROP_SCALE: u32 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaIrError {
    UnsupportedVersion,
    InvalidIdentifier,
    InvalidDigest,
    InvalidPrivacyMetadata,
    InvalidTrack,
    InvalidDerivative,
    UnsortedOrDuplicateIds,
    TooManyEntries,
    TooLarge,
    Serialization,
    InvalidDisplayRequest,
    SourceMismatch,
    UnsupportedDisplayRole,
    InvalidCrop,
    InvalidTiming,
    DisplayDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyClass {
    Public,
    OwnerScoped,
    Personal,
    Sensitive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyMetadata {
    /// Descriptive policy label. This value is not an access grant.
    pub classification: PrivacyClass,
    /// Stable owner scope supplied by the authorizing provider.
    pub owner_scope: String,
    /// Policy reference whose enforcement is external to this IR.
    pub disclosure_policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Still,
    Video,
    Audio,
    Composite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackKind {
    Video,
    Audio,
    Auxiliary,
    Spatial,
    TimedMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timebase {
    pub ticks_per_second_numerator: u32,
    pub ticks_per_second_denominator: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalRegion {
    pub start_tick: u64,
    pub end_tick: u64,
    pub timebase: Timebase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaTrack {
    pub track_id: String,
    pub kind: TrackKind,
    pub region: Option<TemporalRegion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaSource {
    pub provider_id: String,
    pub item_id: String,
    pub revision: String,
    pub sha256: String,
    pub privacy: PrivacyMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaAsset {
    pub asset_id: String,
    pub kind: MediaKind,
    pub tracks: Vec<MediaTrack>,
    pub native_metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivativeKind {
    Thumbnail,
    PosterFrame,
    Transcript,
    MetadataIndex,
    ThemeIcon,
    DocumentPreview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaDerivative {
    pub derivative_id: String,
    pub kind: DerivativeKind,
    /// Exact source content address from which this derivative was made.
    pub source_sha256: String,
    pub output_sha256: String,
    pub privacy: PrivacyMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaIr {
    pub version: u16,
    pub source: MediaSource,
    pub asset: MediaAsset,
    /// IDs must be strictly increasing for a canonical representation.
    pub derivatives: Vec<MediaDerivative>,
}

/// Presentation requested by a widget. The request is descriptive only; the
/// broker must authorize the source separately before resolving it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayRole {
    Preview,
    Video,
    Audio,
    Overlay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayFallback {
    PosterFrame,
    Thumbnail,
    ThemeIcon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaSourceRef {
    pub provider_id: String,
    pub item_id: String,
    pub revision: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CropRectPpm {
    /// Normalized fixed-point coordinates in millionths of the source extent.
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl CropRectPpm {
    fn validate(&self) -> Result<(), MediaIrError> {
        if self.width == 0
            || self.height == 0
            || self.x > CROP_SCALE
            || self.y > CROP_SCALE
            || self.width > CROP_SCALE
            || self.height > CROP_SCALE
            || self.x.saturating_add(self.width) > CROP_SCALE
            || self.y.saturating_add(self.height) > CROP_SCALE
        {
            return Err(MediaIrError::InvalidCrop);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetMediaRequest {
    pub widget_id: String,
    pub source: MediaSourceRef,
    pub role: DisplayRole,
    pub track_id: Option<String>,
    pub crop: Option<CropRectPpm>,
    pub timing: Option<TemporalRegion>,
    /// Ordered fallback preference. Only these derivative classes may be
    /// selected when the source cannot serve the requested role.
    pub allowed_fallbacks: Vec<DisplayFallback>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveDisplayRole {
    Preview,
    Video,
    Audio,
    Overlay,
    PosterFrame,
    Thumbnail,
    ThemeIcon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selection", rename_all = "snake_case", deny_unknown_fields)]
pub enum DisplaySelection {
    Source {
        sha256: String,
    },
    Derivative {
        derivative_id: String,
        kind: DerivativeKind,
        sha256: String,
    },
}

/// Resolved, immutable display provenance. This is not a renderer instruction
/// with authority: it records the selected source/derivative and the widget's
/// explicit fallback policy for later broker and renderer checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayBinding {
    pub version: u16,
    pub widget_id: String,
    pub source: MediaSourceRef,
    pub media_ir_sha256: String,
    pub requested_role: DisplayRole,
    pub effective_role: EffectiveDisplayRole,
    pub selection: DisplaySelection,
    pub track_id: Option<String>,
    pub crop: Option<CropRectPpm>,
    pub timing: Option<TemporalRegion>,
    pub allowed_fallbacks: Vec<DisplayFallback>,
    pub used_fallback: bool,
}

/// Trusted caller context supplied by the provider that loaded the media IR.
/// This is an explicit local policy input, not a portable grant token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayAuthorization {
    pub caller_owner_scope: String,
    pub policy_id: String,
    pub maximum_classification: PrivacyClass,
}

/// Check that a resolved display binding remains within an explicitly supplied
/// provider policy. A digest or DisplayBinding alone never grants access.
pub fn authorize_display_binding(
    media: &MediaIr,
    binding: &DisplayBinding,
    authorization: &DisplayAuthorization,
) -> Result<(), MediaIrError> {
    media.validate()?;
    // DisplayBinding is a public serialized value, so do not trust its role,
    // widget, fallback, track, crop, or timing fields just because the source
    // digest matches. Re-resolve the original request and require the entire
    // binding to equal the canonical result before authorizing its bytes.
    let request = WidgetMediaRequest {
        widget_id: binding.widget_id.clone(),
        source: binding.source.clone(),
        role: binding.requested_role.clone(),
        track_id: binding.track_id.clone(),
        crop: binding.crop.clone(),
        timing: binding.timing.clone(),
        allowed_fallbacks: binding.allowed_fallbacks.clone(),
    };
    let resolved = media
        .resolve_display(&request)
        .map_err(|_| MediaIrError::DisplayDenied)?;
    if &resolved != binding
        || authorization.caller_owner_scope.is_empty()
        || authorization.policy_id.is_empty()
    {
        return Err(MediaIrError::DisplayDenied);
    }
    let privacy = match &binding.selection {
        DisplaySelection::Source { sha256 } if sha256 == &media.source.sha256 => {
            &media.source.privacy
        }
        DisplaySelection::Derivative {
            derivative_id,
            kind,
            sha256,
        } => media
            .derivatives
            .iter()
            .find(|derivative| {
                derivative.derivative_id == *derivative_id
                    && derivative.kind == *kind
                    && derivative.output_sha256 == *sha256
                    && derivative.source_sha256 == media.source.sha256
            })
            .map(|derivative| &derivative.privacy)
            .ok_or(MediaIrError::DisplayDenied)?,
        _ => return Err(MediaIrError::DisplayDenied),
    };
    if privacy.disclosure_policy_id != authorization.policy_id
        || privacy.classification > authorization.maximum_classification
        || (privacy.classification != PrivacyClass::Public
            && privacy.owner_scope != authorization.caller_owner_scope)
    {
        return Err(MediaIrError::DisplayDenied);
    }
    Ok(())
}

impl WidgetMediaRequest {
    fn validate(&self) -> Result<(), MediaIrError> {
        validate_identifier(&self.widget_id)?;
        validate_identifier(&self.source.provider_id)?;
        validate_identifier(&self.source.item_id)?;
        validate_identifier(&self.source.revision)?;
        validate_digest(&self.source.sha256)?;
        if self.allowed_fallbacks.len() > MAX_DISPLAY_FALLBACKS {
            return Err(MediaIrError::InvalidDisplayRequest);
        }
        for (index, fallback) in self.allowed_fallbacks.iter().enumerate() {
            if self.allowed_fallbacks[..index].contains(fallback) {
                return Err(MediaIrError::InvalidDisplayRequest);
            }
        }
        if let Some(track_id) = &self.track_id {
            validate_identifier(track_id)?;
        }
        if let Some(crop) = &self.crop {
            crop.validate()?;
        }
        if let Some(timing) = &self.timing {
            validate_region(timing)?;
        }
        Ok(())
    }
}

impl MediaIr {
    /// Resolve a widget request against this exact revision's declared media
    /// capabilities. Authorization, live-source admission, and rendering stay
    /// outside this model.
    pub fn resolve_display(
        &self,
        request: &WidgetMediaRequest,
    ) -> Result<DisplayBinding, MediaIrError> {
        self.validate()?;
        request.validate()?;
        let source = MediaSourceRef {
            provider_id: self.source.provider_id.clone(),
            item_id: self.source.item_id.clone(),
            revision: self.source.revision.clone(),
            sha256: self.source.sha256.clone(),
        };
        if request.source != source {
            return Err(MediaIrError::SourceMismatch);
        }

        if let Some(effective_role) = self.primary_role(request)? {
            let selection = DisplaySelection::Source {
                sha256: self.source.sha256.clone(),
            };
            return Ok(self.display_binding(request, source, effective_role, selection, false));
        }

        for fallback in &request.allowed_fallbacks {
            let derivative_kind = match fallback {
                DisplayFallback::PosterFrame => DerivativeKind::PosterFrame,
                DisplayFallback::Thumbnail => DerivativeKind::Thumbnail,
                DisplayFallback::ThemeIcon => DerivativeKind::ThemeIcon,
            };
            if let Some(derivative) = self
                .derivatives
                .iter()
                .find(|derivative| derivative.kind == derivative_kind)
            {
                let effective_role = match fallback {
                    DisplayFallback::PosterFrame => EffectiveDisplayRole::PosterFrame,
                    DisplayFallback::Thumbnail => EffectiveDisplayRole::Thumbnail,
                    DisplayFallback::ThemeIcon => EffectiveDisplayRole::ThemeIcon,
                };
                return Ok(self.display_binding(
                    request,
                    source,
                    effective_role,
                    DisplaySelection::Derivative {
                        derivative_id: derivative.derivative_id.clone(),
                        kind: derivative.kind.clone(),
                        sha256: derivative.output_sha256.clone(),
                    },
                    true,
                ));
            }
        }
        Err(MediaIrError::UnsupportedDisplayRole)
    }

    fn primary_role(
        &self,
        request: &WidgetMediaRequest,
    ) -> Result<Option<EffectiveDisplayRole>, MediaIrError> {
        let track = request
            .track_id
            .as_deref()
            .map(|track_id| {
                self.asset
                    .tracks
                    .iter()
                    .find(|track| track.track_id == track_id)
                    .ok_or(MediaIrError::UnsupportedDisplayRole)
            })
            .transpose()?;
        match request.role {
            DisplayRole::Preview => {
                if request.track_id.is_some() || request.timing.is_some() {
                    return Err(MediaIrError::InvalidDisplayRequest);
                }
                Ok((self.asset.kind == MediaKind::Still).then_some(EffectiveDisplayRole::Preview))
            }
            DisplayRole::Video => {
                let track = track.ok_or(MediaIrError::UnsupportedDisplayRole)?;
                if !matches!(self.asset.kind, MediaKind::Video | MediaKind::Composite)
                    || track.kind != TrackKind::Video
                {
                    return Ok(None);
                }
                validate_track_timing(track, request.timing.as_ref())?;
                Ok(Some(EffectiveDisplayRole::Video))
            }
            DisplayRole::Audio => {
                if request.crop.is_some() {
                    return Err(MediaIrError::InvalidDisplayRequest);
                }
                let track = track.ok_or(MediaIrError::UnsupportedDisplayRole)?;
                if !matches!(self.asset.kind, MediaKind::Audio | MediaKind::Composite)
                    || track.kind != TrackKind::Audio
                {
                    return Ok(None);
                }
                validate_track_timing(track, request.timing.as_ref())?;
                Ok(Some(EffectiveDisplayRole::Audio))
            }
            DisplayRole::Overlay => {
                let track = track.ok_or(MediaIrError::UnsupportedDisplayRole)?;
                if !matches!(track.kind, TrackKind::Spatial | TrackKind::TimedMetadata) {
                    return Ok(None);
                }
                validate_track_timing(track, request.timing.as_ref())?;
                Ok(Some(EffectiveDisplayRole::Overlay))
            }
        }
    }

    fn display_binding(
        &self,
        request: &WidgetMediaRequest,
        source: MediaSourceRef,
        effective_role: EffectiveDisplayRole,
        selection: DisplaySelection,
        used_fallback: bool,
    ) -> DisplayBinding {
        DisplayBinding {
            version: 1,
            widget_id: request.widget_id.clone(),
            source,
            media_ir_sha256: self
                .canonical_sha256()
                .expect("validated MediaIR canonicalizes"),
            requested_role: request.role.clone(),
            effective_role,
            selection,
            track_id: if used_fallback {
                None
            } else {
                request.track_id.clone()
            },
            crop: request.crop.clone(),
            timing: if used_fallback {
                None
            } else {
                request.timing.clone()
            },
            allowed_fallbacks: request.allowed_fallbacks.clone(),
            used_fallback,
        }
    }
}

fn validate_region(region: &TemporalRegion) -> Result<(), MediaIrError> {
    if region.end_tick <= region.start_tick
        || region.timebase.ticks_per_second_numerator == 0
        || region.timebase.ticks_per_second_denominator == 0
    {
        return Err(MediaIrError::InvalidTiming);
    }
    Ok(())
}

fn validate_track_timing(
    track: &MediaTrack,
    requested: Option<&TemporalRegion>,
) -> Result<(), MediaIrError> {
    let Some(track_region) = track.region.as_ref() else {
        return if requested.is_none() {
            Ok(())
        } else {
            Err(MediaIrError::InvalidTiming)
        };
    };
    let Some(requested) = requested else {
        return Err(MediaIrError::InvalidTiming);
    };
    validate_region(requested)?;
    if requested.timebase != track_region.timebase
        || requested.start_tick < track_region.start_tick
        || requested.end_tick > track_region.end_tick
    {
        return Err(MediaIrError::InvalidTiming);
    }
    Ok(())
}

impl MediaIr {
    pub fn validate(&self) -> Result<(), MediaIrError> {
        if self.version != MEDIA_IR_VERSION {
            return Err(MediaIrError::UnsupportedVersion);
        }
        validate_identifier(&self.source.provider_id)?;
        validate_identifier(&self.source.item_id)?;
        validate_identifier(&self.source.revision)?;
        validate_digest(&self.source.sha256)?;
        validate_privacy(&self.source.privacy)?;
        validate_identifier(&self.asset.asset_id)?;
        if self.asset.tracks.len() > MAX_TRACKS
            || self.asset.native_metadata.len() > MAX_METADATA_FIELDS
        {
            return Err(MediaIrError::TooManyEntries);
        }
        validate_strictly_sorted(
            self.asset
                .tracks
                .iter()
                .map(|track| track.track_id.as_str()),
        )?;
        for track in &self.asset.tracks {
            validate_identifier(&track.track_id)?;
            if let Some(region) = &track.region {
                if region.end_tick <= region.start_tick
                    || region.timebase.ticks_per_second_numerator == 0
                    || region.timebase.ticks_per_second_denominator == 0
                {
                    return Err(MediaIrError::InvalidTrack);
                }
            }
        }
        for (key, value) in &self.asset.native_metadata {
            validate_identifier(key)?;
            validate_text(value, 4096)?;
        }
        if self.derivatives.len() > MAX_DERIVATIVES {
            return Err(MediaIrError::TooManyEntries);
        }
        validate_strictly_sorted(
            self.derivatives
                .iter()
                .map(|derivative| derivative.derivative_id.as_str()),
        )?;
        for derivative in &self.derivatives {
            validate_identifier(&derivative.derivative_id)?;
            validate_digest(&derivative.source_sha256)?;
            validate_digest(&derivative.output_sha256)?;
            validate_privacy(&derivative.privacy)?;
            if derivative.source_sha256 != self.source.sha256
                || derivative.privacy.owner_scope != self.source.privacy.owner_scope
                || derivative.privacy.classification < self.source.privacy.classification
            {
                return Err(MediaIrError::InvalidDerivative);
            }
        }
        Ok(())
    }

    /// Serialize the validated IR with stable struct-field order, sorted map
    /// keys and canonical ID ordering enforced by `validate`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, MediaIrError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| MediaIrError::Serialization)?;
        if bytes.len() > MAX_MEDIA_IR_BYTES {
            return Err(MediaIrError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn canonical_sha256(&self) -> Result<String, MediaIrError> {
        Ok(format!("{:x}", Sha256::digest(self.canonical_bytes()?)))
    }
}

fn validate_identifier(value: &str) -> Result<(), MediaIrError> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(|character| character.is_control())
    {
        return Err(MediaIrError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_text(value: &str, max_bytes: usize) -> Result<(), MediaIrError> {
    if value.len() > max_bytes || value.chars().any(|character| character.is_control()) {
        return Err(MediaIrError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), MediaIrError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(MediaIrError::InvalidDigest);
    }
    Ok(())
}

fn validate_privacy(privacy: &PrivacyMetadata) -> Result<(), MediaIrError> {
    validate_identifier(&privacy.owner_scope)?;
    validate_identifier(&privacy.disclosure_policy_id)
        .map_err(|_| MediaIrError::InvalidPrivacyMetadata)
}

fn validate_strictly_sorted<'a>(values: impl Iterator<Item = &'a str>) -> Result<(), MediaIrError> {
    let mut previous = None;
    for value in values {
        if previous.is_some_and(|prior| prior >= value) {
            return Err(MediaIrError::UnsortedOrDuplicateIds);
        }
        previous = Some(value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_ir() -> MediaIr {
        MediaIr {
            version: MEDIA_IR_VERSION,
            source: MediaSource {
                provider_id: "capture-store".into(),
                item_id: "capture-42".into(),
                revision: "rev-7".into(),
                sha256: "a".repeat(64),
                privacy: PrivacyMetadata {
                    classification: PrivacyClass::Personal,
                    owner_scope: "owner-1".into(),
                    disclosure_policy_id: "policy-media-v1".into(),
                },
            },
            asset: MediaAsset {
                asset_id: "asset-42".into(),
                kind: MediaKind::Video,
                tracks: vec![MediaTrack {
                    track_id: "video-main".into(),
                    kind: TrackKind::Video,
                    region: Some(TemporalRegion {
                        start_tick: 0,
                        end_tick: 900,
                        timebase: Timebase {
                            ticks_per_second_numerator: 30,
                            ticks_per_second_denominator: 1,
                        },
                    }),
                }],
                native_metadata: BTreeMap::from([
                    ("codec".into(), "example-codec".into()),
                    ("width".into(), "1920".into()),
                ]),
            },
            derivatives: vec![MediaDerivative {
                derivative_id: "poster-1".into(),
                kind: DerivativeKind::PosterFrame,
                source_sha256: "a".repeat(64),
                output_sha256: "b".repeat(64),
                privacy: PrivacyMetadata {
                    classification: PrivacyClass::Sensitive,
                    owner_scope: "owner-1".into(),
                    disclosure_policy_id: "policy-derived-v1".into(),
                },
            }],
        }
    }

    fn request(ir: &MediaIr, role: DisplayRole) -> WidgetMediaRequest {
        WidgetMediaRequest {
            widget_id: "widget-preview".into(),
            source: MediaSourceRef {
                provider_id: ir.source.provider_id.clone(),
                item_id: ir.source.item_id.clone(),
                revision: ir.source.revision.clone(),
                sha256: ir.source.sha256.clone(),
            },
            role,
            track_id: None,
            crop: None,
            timing: None,
            allowed_fallbacks: Vec::new(),
        }
    }

    #[test]
    fn valid_media_ir_is_canonical_and_binds_derivative_to_source() {
        let ir = valid_ir();
        ir.validate().unwrap();
        assert_eq!(ir.canonical_bytes().unwrap(), ir.canonical_bytes().unwrap());
        assert_eq!(ir.canonical_sha256().unwrap().len(), 64);
    }

    #[test]
    fn shared_media_vector_has_stable_digest_and_source_binding() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/test-vectors/media-ir-v1.json"))
                .unwrap();
        let expected = vector["expected_canonical_sha256"].as_str().unwrap();
        let ir: MediaIr = serde_json::from_value(vector["media_ir"].clone()).unwrap();
        assert_eq!(ir.canonical_sha256().unwrap(), expected);
        assert_eq!(ir.derivatives[0].source_sha256, ir.source.sha256);
    }

    #[test]
    fn rejects_derivative_source_mismatch_or_privacy_weakening() {
        let mut ir = valid_ir();
        ir.derivatives[0].source_sha256 = "c".repeat(64);
        assert_eq!(ir.validate(), Err(MediaIrError::InvalidDerivative));

        let mut ir = valid_ir();
        ir.derivatives[0].privacy.classification = PrivacyClass::Public;
        assert_eq!(ir.validate(), Err(MediaIrError::InvalidDerivative));
    }

    #[test]
    fn rejects_duplicate_ordering_bad_timebase_and_unknown_version() {
        let mut ir = valid_ir();
        ir.asset.tracks.push(ir.asset.tracks[0].clone());
        assert_eq!(ir.validate(), Err(MediaIrError::UnsortedOrDuplicateIds));

        let mut ir = valid_ir();
        ir.asset.tracks[0]
            .region
            .as_mut()
            .unwrap()
            .timebase
            .ticks_per_second_denominator = 0;
        assert_eq!(ir.validate(), Err(MediaIrError::InvalidTrack));

        let mut ir = valid_ir();
        ir.version = 2;
        assert_eq!(ir.validate(), Err(MediaIrError::UnsupportedVersion));
    }

    #[test]
    fn canonical_serialization_rejects_oversize_metadata() {
        let mut ir = valid_ir();
        ir.asset
            .native_metadata
            .insert("large".into(), "x".repeat(5000));
        assert_eq!(ir.canonical_bytes(), Err(MediaIrError::InvalidIdentifier));
    }

    #[test]
    fn video_display_binds_exact_revision_crop_timing_and_media_ir_digest() {
        let ir = valid_ir();
        let mut request = request(&ir, DisplayRole::Video);
        request.track_id = Some("video-main".into());
        request.timing = Some(TemporalRegion {
            start_tick: 0,
            end_tick: 900,
            timebase: Timebase {
                ticks_per_second_numerator: 30,
                ticks_per_second_denominator: 1,
            },
        });
        request.crop = Some(CropRectPpm {
            x: 100_000,
            y: 0,
            width: 800_000,
            height: 1_000_000,
        });
        request.timing = Some(TemporalRegion {
            start_tick: 100,
            end_tick: 500,
            timebase: Timebase {
                ticks_per_second_numerator: 30,
                ticks_per_second_denominator: 1,
            },
        });

        let binding = ir.resolve_display(&request).unwrap();
        assert_eq!(binding.effective_role, EffectiveDisplayRole::Video);
        assert!(!binding.used_fallback);
        assert_eq!(binding.track_id.as_deref(), Some("video-main"));
        assert_eq!(binding.crop, request.crop);
        assert_eq!(binding.timing, request.timing);
        assert_eq!(binding.source.revision, "rev-7");
        assert_eq!(binding.media_ir_sha256, ir.canonical_sha256().unwrap());
        assert_eq!(
            binding.selection,
            DisplaySelection::Source {
                sha256: ir.source.sha256
            }
        );
    }

    #[test]
    fn preview_uses_only_an_explicitly_allowed_provenance_bound_poster() {
        let ir = valid_ir();
        let mut request = request(&ir, DisplayRole::Preview);
        request.allowed_fallbacks = vec![DisplayFallback::PosterFrame];

        let binding = ir.resolve_display(&request).unwrap();
        assert_eq!(binding.effective_role, EffectiveDisplayRole::PosterFrame);
        assert!(binding.used_fallback);
        assert_eq!(binding.track_id, None);
        assert_eq!(binding.timing, None);
        assert_eq!(
            binding.selection,
            DisplaySelection::Derivative {
                derivative_id: "poster-1".into(),
                kind: DerivativeKind::PosterFrame,
                sha256: "b".repeat(64),
            }
        );

        let mut denied = request;
        denied.allowed_fallbacks.clear();
        assert_eq!(
            ir.resolve_display(&denied),
            Err(MediaIrError::UnsupportedDisplayRole)
        );
    }

    #[test]
    fn display_resolution_rejects_source_crop_and_timing_mismatch() {
        let ir = valid_ir();
        let mut request = request(&ir, DisplayRole::Video);
        request.track_id = Some("video-main".into());
        request.timing = Some(TemporalRegion {
            start_tick: 100,
            end_tick: 500,
            timebase: Timebase {
                ticks_per_second_numerator: 30,
                ticks_per_second_denominator: 1,
            },
        });
        request.source.revision = "rev-8".into();
        assert_eq!(
            ir.resolve_display(&request),
            Err(MediaIrError::SourceMismatch)
        );

        request.source.revision = "rev-7".into();
        request.crop = Some(CropRectPpm {
            x: 900_000,
            y: 0,
            width: 200_000,
            height: 1_000_000,
        });
        assert_eq!(ir.resolve_display(&request), Err(MediaIrError::InvalidCrop));

        request.crop = None;
        request.timing.as_mut().unwrap().end_tick = 901;
        assert_eq!(
            ir.resolve_display(&request),
            Err(MediaIrError::InvalidTiming)
        );
    }

    #[test]
    fn display_fallback_list_is_bounded_and_rejects_duplicates() {
        let ir = valid_ir();
        let mut request = request(&ir, DisplayRole::Preview);
        request.allowed_fallbacks =
            vec![DisplayFallback::PosterFrame, DisplayFallback::PosterFrame];
        assert_eq!(
            ir.resolve_display(&request),
            Err(MediaIrError::InvalidDisplayRequest)
        );

        request.allowed_fallbacks = vec![
            DisplayFallback::PosterFrame,
            DisplayFallback::Thumbnail,
            DisplayFallback::ThemeIcon,
            DisplayFallback::ThemeIcon,
        ];
        assert_eq!(
            ir.resolve_display(&request),
            Err(MediaIrError::InvalidDisplayRequest)
        );
    }

    #[test]
    fn display_authorization_binds_owner_policy_classification_and_ir() {
        let ir = valid_ir();
        let mut request = request(&ir, DisplayRole::Video);
        request.track_id = Some("video-main".into());
        request.timing = Some(TemporalRegion {
            start_tick: 0,
            end_tick: 900,
            timebase: Timebase {
                ticks_per_second_numerator: 30,
                ticks_per_second_denominator: 1,
            },
        });
        let binding = ir.resolve_display(&request).unwrap();
        let authorization = DisplayAuthorization {
            caller_owner_scope: "owner-1".into(),
            policy_id: "policy-media-v1".into(),
            maximum_classification: PrivacyClass::Sensitive,
        };
        assert_eq!(
            authorize_display_binding(&ir, &binding, &authorization),
            Ok(())
        );

        let mut denied = authorization.clone();
        denied.caller_owner_scope = "owner-2".into();
        assert_eq!(
            authorize_display_binding(&ir, &binding, &denied),
            Err(MediaIrError::DisplayDenied)
        );
        let mut denied = authorization.clone();
        denied.maximum_classification = PrivacyClass::OwnerScoped;
        assert_eq!(
            authorize_display_binding(&ir, &binding, &denied),
            Err(MediaIrError::DisplayDenied)
        );
        let mut tampered = binding;
        tampered.media_ir_sha256 = "f".repeat(64);
        assert_eq!(
            authorize_display_binding(&ir, &tampered, &authorization),
            Err(MediaIrError::DisplayDenied)
        );
    }

    #[test]
    fn display_authorization_checks_selected_derivative_policy() {
        let mut ir = valid_ir();
        ir.source.privacy.classification = PrivacyClass::Public;
        let mut request = request(&ir, DisplayRole::Preview);
        request.allowed_fallbacks = vec![DisplayFallback::PosterFrame];
        let binding = ir.resolve_display(&request).unwrap();
        let authorization = DisplayAuthorization {
            caller_owner_scope: "owner-1".into(),
            policy_id: "policy-media-v1".into(),
            maximum_classification: PrivacyClass::Sensitive,
        };
        assert_eq!(
            authorize_display_binding(&ir, &binding, &authorization),
            Err(MediaIrError::DisplayDenied)
        );
    }

    #[test]
    fn display_authorization_rejects_forged_resolver_fields() {
        let ir = valid_ir();
        let mut request = request(&ir, DisplayRole::Video);
        request.track_id = Some("video-main".into());
        request.timing = Some(TemporalRegion {
            start_tick: 0,
            end_tick: 900,
            timebase: Timebase {
                ticks_per_second_numerator: 30,
                ticks_per_second_denominator: 1,
            },
        });
        let binding = ir.resolve_display(&request).unwrap();
        let authorization = DisplayAuthorization {
            caller_owner_scope: "owner-1".into(),
            policy_id: "policy-media-v1".into(),
            maximum_classification: PrivacyClass::Sensitive,
        };

        let mut forged = binding.clone();
        forged.effective_role = EffectiveDisplayRole::Preview;
        assert_eq!(
            authorize_display_binding(&ir, &forged, &authorization),
            Err(MediaIrError::DisplayDenied)
        );

        let mut forged = binding.clone();
        forged.used_fallback = true;
        assert_eq!(
            authorize_display_binding(&ir, &forged, &authorization),
            Err(MediaIrError::DisplayDenied)
        );

        let mut forged = binding;
        forged.version = 2;
        assert_eq!(
            authorize_display_binding(&ir, &forged, &authorization),
            Err(MediaIrError::DisplayDenied)
        );
    }
}
