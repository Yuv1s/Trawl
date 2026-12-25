//! What a registry hive says about the USB devices that were plugged into
//! the machine it came from.
//!
//! [`crate::regf`] reads the format. This reads the meaning, which is a
//! separate job and a much less certain one. The format is a specification;
//! this is a set of conventions about where Windows happens to write things,
//! and it can be wrong in ways a parser cannot: a key may have been touched
//! by something other than the event it usually records.
//!
//! So the claim here is deliberately narrow. A key carries the time it was
//! last written, and `USBSTOR` keys are written when a device is connected,
//! which makes that timestamp the best evidence in the hive for when a stick
//! was last plugged in. It is not a connection log, nothing here says the
//! device was ever removed, and a key can be rewritten by a driver update
//! that had nothing to do with anyone touching a port. What gets reported is
//! the timestamp and what it is, rather than a conclusion drawn from it.
//!
//! The one inference made outright is the serial number, because the rule is
//! exact rather than probabilistic: when the second character of a device's
//! instance identifier is an ampersand, the device did not report a serial
//! and Windows generated the identifier itself. That distinction matters,
//! since an identifier of the first kind follows the physical device between
//! machines and one of the second kind does not.

use crate::regf::{utf16, Hive, Key};
use std::collections::HashMap;

/// Devices one report carries. Every device is a pair of keys, so a hive that lists
/// the same keys under each other turns a few hundred cells into the square of that.
/// A machine has seen dozens.
const MAX_DEVICES: usize = 4096;

/// Control sets read. Real hives keep two or three, and each is several walks.
const MAX_CONTROL_SETS: usize = 64;

/// Volumes one report carries from each of the keys that name them.
const MAX_VOLUMES: usize = 4096;

/// Bytes read of the device a mounted volume is on, which is a path of a few hundred.
const VOLUME_BYTES: usize = 1024;

const MOUNT_POINTS: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2";
const PORTABLE_DEVICES: &str = "Microsoft\\Windows Portable Devices\\Devices";

/// One volume the hive remembers. No single hive says which user opened a stick: SYSTEM
/// ties a volume to its device, a user's hive says which volumes they opened, and
/// SOFTWARE keeps the name a volume was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub source: &'static str,
    /// The volume's identifier in braces, or its drive letter. Empty from SOFTWARE.
    pub id: String,
    /// The instance identifier of the USB device it is on, where the key says.
    pub serial: String,
    pub name: String,
    /// When the volume's own key was last written. `MountedDevices` keeps every volume
    /// in one key, whose time belongs to none of them, so it gives none.
    pub written: String,
}

/// One device the hive remembers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Which key this came out of, since the three carry different evidence.
    pub source: &'static str,
    pub vendor: String,
    pub product: String,
    pub revision: String,
    /// The instance identifier, which is the device's own serial when it had
    /// one to give.
    pub serial: String,
    pub friendly_name: String,
    /// When the device's own key was last written.
    pub last_written: String,
    /// True when Windows made the identifier up because the device reported
    /// no serial of its own.
    pub generated_serial: bool,
}

/// A key worth naming in the report, for orientation rather than evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLine {
    pub name: String,
    pub subkeys: usize,
    pub values: usize,
    pub written: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub version: String,
    /// Which hive this is, worked out from the path it names for itself and
    /// the keys at its root.
    pub kind: &'static str,
    pub file_name: String,
    pub written: String,
    pub root: String,
    pub top: Vec<KeyLine>,
    pub devices: Vec<Device>,
    pub volumes: Vec<Volume>,
    /// Volumes past what a report carries.
    pub volumes_left: usize,
    /// The paths that were looked at, so an empty result says which it is:
    /// a hive with no device history, or a hive that would never have held
    /// any in the first place.
    pub searched: Vec<String>,
}

/// Which hive this is.
///
/// The name a hive carries for itself is the best evidence, since Windows
/// writes the path it was loaded from. A hive that was renamed or carved out
/// of an image may not have one, so the keys at the root are the fallback:
/// each kind of hive has a set that only it has.
fn identify(hive: &Hive, root: &Key, top: &[KeyLine]) -> &'static str {
    // The last part of the path alone. Every hive under \Windows\System32 has SYSTEM
    // in its path, so looking anywhere in it calls SOFTWARE and SAM by that name.
    let name = hive.file_name.to_ascii_uppercase();
    let base = name.rsplit(['\\', '/']).next().unwrap_or("");
    for (wanted, label) in [
        ("NTUSER.DAT", "NTUSER.DAT"),
        ("USRCLASS.DAT", "UsrClass.dat"),
        ("SYSTEM", "SYSTEM"),
        ("SOFTWARE", "SOFTWARE"),
        ("SECURITY", "SECURITY"),
        ("SAM", "SAM"),
    ] {
        // Left an extension for a backup's sake: SYSTEM.sav is still SYSTEM.
        if base == wanted || base.strip_prefix(wanted).is_some_and(|rest| rest.starts_with('.')) {
            return label;
        }
    }

    let has = |wanted: &str| top.iter().any(|k| k.name.eq_ignore_ascii_case(wanted));
    if has("Select") && has("ControlSet001") {
        "SYSTEM"
    } else if has("Microsoft") && has("Classes") {
        "SOFTWARE"
    } else if has("Environment") && has("Control Panel") {
        "NTUSER.DAT"
    } else {
        let _ = root;
        "an unrecognised hive"
    }
}

/// Splits a `USBSTOR` device key name into what it names.
///
/// The format is `Disk&Ven_X&Prod_Y&Rev_Z`, with underscores where the
/// original text had spaces, which is why the product usually reads as one
/// long run of words.
fn parse_device_name(name: &str) -> (String, String, String) {
    let mut vendor = String::new();
    let mut product = String::new();
    let mut revision = String::new();

    for part in name.split('&') {
        // SOFTWARE keeps these names in capitals.
        let after = |prefix: &str| {
            part.get(..prefix.len())
                .filter(|start| start.eq_ignore_ascii_case(prefix))
                .map(|_| part[prefix.len()..].replace('_', " ").trim().to_string())
        };
        if let Some(value) = after("Ven_") {
            vendor = value;
        } else if let Some(value) = after("Prod_") {
            product = value;
        } else if let Some(value) = after("Rev_") {
            revision = value;
        }
    }

    (vendor, product, revision)
}

/// Whether Windows invented this identifier rather than reading it off the
/// device.
///
/// The rule is the documented one: an ampersand in the second position means
/// the device reported no serial number, so the identifier belongs to the
/// port and the machine rather than to the stick.
fn is_generated(instance: &str) -> bool {
    instance.chars().nth(1) == Some('&')
}

fn value_of(key: &Key, name: &str) -> String {
    key.values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(name))
        .map(|v| v.data.clone())
        .unwrap_or_default()
}

/// Every control set a SYSTEM hive holds. A live machine has one
/// `CurrentControlSet`, but that name exists only in memory: on disk there
/// are numbered sets, and which one was current is named elsewhere. Both are
/// read, since a device may appear in one and not the other.
fn control_sets(hive: &Hive) -> Vec<String> {
    hive.children(hive.root_offset())
        .into_iter()
        .map(|(_, key)| key.name)
        .filter(|name| {
            // By `get`, since a name is whatever the hive says and byte ten can fall
            // in the middle of a character.
            let digits = name.get(10..).filter(|rest| !rest.is_empty());
            name.get(..10)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ControlSet"))
                && digits.is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
        })
        .take(MAX_CONTROL_SETS)
        .collect()
}

/// The `USBSTOR` and `USB` trees, which are two levels deep: a key per
/// device model, and under each one a key per physical device.
fn enumerated_devices(hive: &Hive, base: &str, source: &'static str) -> Vec<Device> {
    let Some((offset, _)) = hive.find(base) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (model_offset, model) in hive.children(offset) {
        let (vendor, product, revision) = parse_device_name(&model.name);

        for (_, instance) in hive.children(model_offset) {
            if out.len() >= MAX_DEVICES {
                return out;
            }
            out.push(Device {
                source,
                // A USB key names a device by its numeric vendor and product
                // codes rather than in words, so the model name is kept as
                // it stands when there is nothing to split out of it.
                vendor: if vendor.is_empty() {
                    model.name.clone()
                } else {
                    vendor.clone()
                },
                product: product.clone(),
                revision: revision.clone(),
                generated_serial: is_generated(&instance.name),
                serial: instance.name.clone(),
                friendly_name: value_of(&instance, "FriendlyName"),
                last_written: instance.written.clone(),
            });
        }
    }

    out
}

/// The model and the instance in a device path whose backslashes are written as #.
///
/// How many parts come before the model varies, so the model is found by what it looks
/// like rather than by counting: it is the part naming a vendor, and the device's own
/// identifier is the part after it.
fn device_path(path: &str) -> (&str, &str) {
    let mut parts = path.split('#').filter(|part| !part.is_empty());
    let model = parts.find(|part| {
        let part = part.to_ascii_uppercase();
        part.contains("VEN_") || part.contains("VID_")
    });
    match model {
        Some(model) => (model, parts.next().unwrap_or_default()),
        None => ("", ""),
    }
}

/// The instance identifier of the USB storage device a path names.
fn storage_serial(path: &str) -> Option<String> {
    if !path.to_ascii_uppercase().contains("USBSTOR") {
        return None;
    }
    let (_, instance) = device_path(path);
    (!instance.is_empty()).then(|| instance.to_string())
}

/// A volume's identifier, in lower case so that two hives agree on it.
fn volume_id(name: &str) -> Option<String> {
    let id = name.strip_prefix('{')?.strip_suffix('}')?;
    (id.len() == 36 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
        .then(|| name.to_ascii_lowercase())
}

/// The volumes each key names, and how many were past the limit.
fn volumes(hive: &Hive) -> (Vec<Volume>, usize) {
    let mut out = Vec::new();
    let mut left = 0;
    let mut keep = |mut found: Vec<Volume>| {
        left += found.len().saturating_sub(MAX_VOLUMES);
        found.truncate(MAX_VOLUMES);
        out.append(&mut found);
    };

    if let Some((offset, _)) = hive.find("MountedDevices") {
        let values = hive.raw_values(offset, VOLUME_BYTES);
        keep(values
            .into_iter()
            .filter_map(|(name, data)| {
                let id = match name.strip_prefix("\\DosDevices\\") {
                    Some(letter) => letter.to_string(),
                    None => volume_id(name.strip_prefix("\\??\\Volume")?)?,
                };
                Some(Volume {
                    source: "MountedDevices",
                    id,
                    serial: storage_serial(&utf16(data))?,
                    name: String::new(),
                    written: String::new(),
                })
            })
            .collect());
    }

    if let Some((offset, _)) = hive.find(MOUNT_POINTS) {
        keep(hive
            .children(offset)
            .into_iter()
            .filter_map(|(_, key)| {
                Some(Volume {
                    source: "MountPoints2",
                    id: volume_id(&key.name)?,
                    serial: String::new(),
                    name: String::new(),
                    written: key.written,
                })
            })
            .collect());
    }

    if let Some((offset, _)) = hive.find(PORTABLE_DEVICES) {
        keep(hive
            .children(offset)
            .into_iter()
            .filter_map(|(_, key)| {
                Some(Volume {
                    source: "Windows Portable Devices",
                    id: String::new(),
                    serial: storage_serial(&key.name)?,
                    name: value_of(&key, "FriendlyName"),
                    written: key.written,
                })
            })
            .collect());
    }

    (out, left)
}

/// `MountPoints2`, which a user hive keeps: one key per volume the user
/// mounted, named after the device that carried it.
fn mount_points(hive: &Hive) -> Vec<Device> {
    let Some((offset, _)) = hive.find(MOUNT_POINTS) else {
        return Vec::new();
    };

    hive.children(offset)
        .into_iter()
        .filter(|(_, key)| key.name.contains("USBSTOR") || key.name.contains("##?#"))
        .take(MAX_DEVICES)
        .map(|(_, key)| {
            let (model, instance) = device_path(&key.name);
            let (vendor, product, revision) = parse_device_name(model);

            Device {
                source: "MountPoints2",
                vendor,
                product,
                revision,
                generated_serial: is_generated(instance),
                serial: instance.to_string(),
                friendly_name: String::new(),
                last_written: key.written.clone(),
            }
        })
        .collect()
}

pub fn read(data: &[u8]) -> Option<Report> {
    let hive = Hive::open(data)?;
    let root = hive.root()?;

    let top: Vec<KeyLine> = hive
        .children(hive.root_offset())
        .into_iter()
        .map(|(_, key)| KeyLine {
            name: key.name,
            subkeys: key.subkeys,
            values: key.values.len(),
            written: key.written,
        })
        .collect();

    let kind = identify(&hive, &root, &top);

    let mut devices: Vec<Device> = Vec::new();
    let mut known: HashMap<(&'static str, String), usize> = HashMap::new();
    let mut searched = Vec::new();

    for set in control_sets(&hive) {
        for (leaf, source) in [("USBSTOR", "USBSTOR"), ("USB", "USB")] {
            let path = format!("{set}\\Enum\\{leaf}");
            for found in enumerated_devices(&hive, &path, source) {
                // A machine keeps several control sets and they are near
                // copies of each other, so one stick is normally recorded in
                // every one of them. That is one device, not three, and the
                // useful timestamp is the latest any of them recorded.
                match known.get(&(found.source, found.serial.clone())) {
                    Some(&at) => {
                        if found.last_written > devices[at].last_written {
                            devices[at].last_written = found.last_written;
                        }
                    }
                    None if devices.len() < MAX_DEVICES => {
                        known.insert((found.source, found.serial.clone()), devices.len());
                        devices.push(found);
                    }
                    None => {}
                }
            }
            searched.push(path);
        }
    }

    let mounts = mount_points(&hive);
    if !mounts.is_empty() || kind == "NTUSER.DAT" {
        searched.push(MOUNT_POINTS.to_string());
    }
    let room = MAX_DEVICES.saturating_sub(devices.len());
    devices.extend(mounts.into_iter().take(room));
    let (volumes, volumes_left) = volumes(&hive);

    Some(Report {
        version: hive.version.clone(),
        kind,
        file_name: hive.file_name.clone(),
        written: hive.written.clone(),
        root: root.name,
        top,
        devices,
        volumes,
        volumes_left,
        searched,
    })
}

pub fn json(data: &[u8]) -> String {
    use crate::json::{push_bool, push_field, push_number, push_string};

    let Some(report) = read(data) else {
        return "null".to_string();
    };

    let mut out = String::from("{");
    push_field(&mut out, "version", &report.version);
    out.push(',');
    push_field(&mut out, "kind", report.kind);
    out.push(',');
    push_field(&mut out, "fileName", &report.file_name);
    out.push(',');
    push_field(&mut out, "written", &report.written);
    out.push(',');
    push_field(&mut out, "root", &report.root);
    out.push(',');

    push_string(&mut out, "searched");
    out.push_str(":[");
    for (i, path) in report.searched.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_string(&mut out, path);
    }
    out.push_str("],");

    push_string(&mut out, "top");
    out.push_str(":[");
    for (i, key) in report.top.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        push_field(&mut out, "name", &key.name);
        out.push(',');
        push_number(&mut out, "subkeys", key.subkeys);
        out.push(',');
        push_number(&mut out, "values", key.values);
        out.push(',');
        push_field(&mut out, "written", &key.written);
        out.push('}');
    }
    out.push_str("],");

    push_string(&mut out, "devices");
    out.push_str(":[");
    for (i, device) in report.devices.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        push_field(&mut out, "source", device.source);
        out.push(',');
        push_field(&mut out, "vendor", &device.vendor);
        out.push(',');
        push_field(&mut out, "product", &device.product);
        out.push(',');
        push_field(&mut out, "revision", &device.revision);
        out.push(',');
        push_field(&mut out, "serial", &device.serial);
        out.push(',');
        push_field(&mut out, "friendlyName", &device.friendly_name);
        out.push(',');
        push_field(&mut out, "lastWritten", &device.last_written);
        out.push(',');
        push_bool(&mut out, "generatedSerial", device.generated_serial);
        out.push('}');
    }
    out.push_str("],");

    push_string(&mut out, "volumes");
    out.push_str(":[");
    for (i, volume) in report.volumes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        push_field(&mut out, "source", volume.source);
        out.push(',');
        push_field(&mut out, "id", &volume.id);
        out.push(',');
        push_field(&mut out, "serial", &volume.serial);
        out.push(',');
        push_field(&mut out, "name", &volume.name);
        out.push(',');
        push_field(&mut out, "written", &volume.written);
        out.push('}');
    }
    out.push_str("],");
    push_number(&mut out, "volumesLeft", report.volumes_left);
    out.push('}');

    out
}

#[cfg(test)]
mod tests;
