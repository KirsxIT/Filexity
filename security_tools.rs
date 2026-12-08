use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::SystemTime;

const ENCRYPTED_FILE_MAGIC: &[u8] = b"G256ENC1";
const PROTECTED_DATA_MAGIC: &[u8] = b"G256DATA1";
const DPAPI_ENTROPY: &[u8] = b"Gardian256 file encryption v1";
const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
const MAX_PREFIX_SIZE: usize = 1024 * 1024;
const READ_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct FileAnalysis {
    pub size_bytes: u64,
    pub sha256: String,
    pub entropy_bits_per_byte: f64,
    pub detected_type: String,
    pub binary_details: Option<String>,
    pub created_at: Option<SystemTime>,
    pub modified_at: Option<SystemTime>,
    pub is_hidden: bool,
    pub is_readonly: bool,
}

pub fn analyze_file(path: &Path) -> io::Result<FileAnalysis> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let mut analysis = analyze_reader(file)?;
    analysis.created_at = metadata.created().ok();
    analysis.modified_at = metadata.modified().ok();
    analysis.is_hidden = is_hidden(path, &metadata);
    analysis.is_readonly = metadata.permissions().readonly();
    Ok(analysis)
}

#[cfg(windows)]
fn is_hidden(_path: &Path, metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x2 != 0
}

#[cfg(not(windows))]
fn is_hidden(path: &Path, _metadata: &fs::Metadata) -> bool {
    path.file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with('.'))
}

fn analyze_reader(mut reader: impl Read) -> io::Result<FileAnalysis> {
    let mut hasher = Sha256::new();
    let mut frequencies = [0u64; 256];
    let mut prefix = Vec::with_capacity(MAX_PREFIX_SIZE);
    let mut buffer = [0u8; READ_BUFFER_SIZE];
    let mut size_bytes = 0u64;

    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
        size_bytes = size_bytes.saturating_add(bytes_read as u64);
        for byte in &buffer[..bytes_read] {
            frequencies[usize::from(*byte)] += 1;
        }
        let prefix_bytes = (MAX_PREFIX_SIZE - prefix.len()).min(bytes_read);
        prefix.extend_from_slice(&buffer[..prefix_bytes]);
    }

    let entropy_bits_per_byte = if size_bytes == 0 {
        0.0
    } else {
        frequencies
            .iter()
            .filter(|count| **count > 0)
            .map(|count| {
                let probability = *count as f64 / size_bytes as f64;
                -probability * probability.log2()
            })
            .sum()
    };
    let (detected_type, binary_details) = identify_file_type(&prefix);

    Ok(FileAnalysis {
        size_bytes,
        sha256: format!("{:x}", hasher.finalize()),
        entropy_bits_per_byte,
        detected_type,
        binary_details,
        created_at: None,
        modified_at: None,
        is_hidden: false,
        is_readonly: false,
    })
}

pub fn encrypt_file(source: &Path, destination: &Path) -> Result<(), String> {
    let plaintext = read_limited_file(
        source,
        MAX_FILE_SIZE,
        "Le chiffrement est limité aux fichiers de 256 Mo.",
        "à chiffrer",
    )?;

    let mut protected_data = Vec::with_capacity(PROTECTED_DATA_MAGIC.len() + plaintext.len());
    protected_data.extend_from_slice(PROTECTED_DATA_MAGIC);
    protected_data.extend_from_slice(&plaintext);
    let encrypted = dpapi::protect(&protected_data)?;

    let mut output = Vec::with_capacity(ENCRYPTED_FILE_MAGIC.len() + encrypted.len());
    output.extend_from_slice(ENCRYPTED_FILE_MAGIC);
    output.extend_from_slice(&encrypted);
    write_new_file(destination, &output)
}

pub fn decrypt_file(source: &Path, destination: &Path) -> Result<(), String> {
    let encrypted_file = read_limited_file(
        source,
        MAX_FILE_SIZE + 1024 * 1024,
        "Le fichier chiffré dépasse la taille maximale autorisée.",
        "chiffré",
    )?;
    let encrypted = encrypted_file
        .strip_prefix(ENCRYPTED_FILE_MAGIC)
        .ok_or_else(|| "Ce fichier n’est pas un fichier chiffré Gardian256 reconnu.".to_owned())?;
    let protected_data = dpapi::unprotect(encrypted)?;
    let plaintext = protected_data
        .strip_prefix(PROTECTED_DATA_MAGIC)
        .ok_or_else(|| "Le contenu déchiffré n’a pas le format attendu.".to_owned())?;
    if plaintext.len() as u64 > MAX_FILE_SIZE {
        return Err("Le contenu déchiffré dépasse la taille maximale autorisée.".to_owned());
    }
    write_new_file(destination, plaintext)
}

fn read_limited_file(
    path: &Path,
    max_size: u64,
    size_error: &str,
    description: &str,
) -> Result<Vec<u8>, String> {
    let file = File::open(path)
        .map_err(|error| format!("Impossible d’ouvrir le fichier {description} : {error}"))?;
    let size = file
        .metadata()
        .map_err(|error| format!("Impossible de lire les métadonnées du fichier : {error}"))?
        .len();
    if size > max_size {
        return Err(size_error.to_owned());
    }

    let mut bytes = Vec::with_capacity(size as usize);
    file.take(max_size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Impossible de lire le fichier {description} : {error}"))?;
    if bytes.len() as u64 > max_size {
        return Err(size_error.to_owned());
    }
    Ok(bytes)
}

fn write_new_file(destination: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                format!(
                    "Le fichier de destination existe déjà ; il n’a pas été modifié : {}",
                    destination.display()
                )
            } else {
                format!(
                    "Impossible de créer le fichier de destination {} : {error}",
                    destination.display()
                )
            }
        })?;

    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        return match fs::remove_file(destination) {
            Ok(()) => Err(format!(
                "Échec de l’écriture de {} ; le fichier incomplet a été supprimé : {error}",
                destination.display()
            )),
            Err(cleanup_error) => Err(format!(
                "Échec de l’écriture de {} : {error}. Impossible de supprimer le fichier incomplet : {cleanup_error}",
                destination.display()
            )),
        };
    }
    Ok(())
}

fn identify_file_type(prefix: &[u8]) -> (String, Option<String>) {
    if prefix.starts_with(b"MZ") {
        return identify_pe(prefix);
    }
    if prefix.starts_with(b"\x7fELF") {
        return identify_elf(prefix);
    }
    if prefix.starts_with(b"%PDF-") {
        return ("Document PDF".to_owned(), None);
    }
    if prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06") {
        return ("Archive ZIP".to_owned(), None);
    }
    if prefix.starts_with(b"\x1f\x8b") {
        return ("Archive GZIP".to_owned(), None);
    }
    if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("Image PNG".to_owned(), None);
    }
    if prefix.starts_with(&[0xff, 0xd8, 0xff]) {
        return ("Image JPEG".to_owned(), None);
    }
    if prefix.starts_with(b"GIF87a") || prefix.starts_with(b"GIF89a") {
        return ("Image GIF".to_owned(), None);
    }
    if prefix.starts_with(b"SQLite format 3\0") {
        return ("Base de données SQLite".to_owned(), None);
    }
    if prefix.starts_with(b"#!") {
        return ("Script avec shebang".to_owned(), None);
    }
    if is_mach_o(prefix) {
        return ("Binaire Mach-O".to_owned(), None);
    }
    ("Type non reconnu par signature".to_owned(), None)
}

fn identify_pe(prefix: &[u8]) -> (String, Option<String>) {
    let Some(pe_offset) = read_u32_le(prefix, 0x3c).map(|offset| offset as usize) else {
        return ("Fichier avec en-tête MZ incomplet".to_owned(), None);
    };
    let Some(signature_end) = pe_offset.checked_add(4) else {
        return (
            "Fichier avec en-tête MZ, en-tête PE hors limite".to_owned(),
            None,
        );
    };
    let Some(signature) = prefix.get(pe_offset..signature_end) else {
        return (
            "Fichier avec en-tête MZ, en-tête PE absent ou hors limite".to_owned(),
            None,
        );
    };
    if signature != b"PE\0\0" {
        return (
            "Fichier avec en-tête MZ, format PE non détecté".to_owned(),
            None,
        );
    }

    let Some(file_header) = pe_offset.checked_add(4) else {
        return (
            "Fichier avec en-tête MZ, en-tête PE hors limite".to_owned(),
            None,
        );
    };
    let Some(optional_header) = file_header.checked_add(20) else {
        return ("En-tête PE hors limite".to_owned(), None);
    };
    let Some(machine) = read_u16_le(prefix, file_header) else {
        return ("En-tête PE tronqué".to_owned(), None);
    };
    let Some(section_count_offset) = file_header.checked_add(2) else {
        return ("En-tête PE hors limite".to_owned(), None);
    };
    let Some(section_count) = read_u16_le(prefix, section_count_offset) else {
        return ("En-tête PE tronqué".to_owned(), None);
    };
    let Some(optional_size_offset) = file_header.checked_add(16) else {
        return ("En-tête PE hors limite".to_owned(), None);
    };
    let Some(optional_header_size) = read_u16_le(prefix, optional_size_offset) else {
        return ("En-tête PE tronqué".to_owned(), None);
    };
    let optional_header_size = optional_header_size as usize;
    let optional_magic = read_u16_le(prefix, optional_header);
    let bitness = match optional_magic {
        Some(0x10b) => "PE32",
        Some(0x20b) => "PE32+",
        _ => "PE",
    };
    let architecture = match machine {
        0x014c => "x86",
        0x8664 => "x64",
        0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "ARM64",
        _ => "architecture inconnue",
    };
    let subsystem_offset = optional_header.checked_add(68);
    let subsystem = if optional_header_size >= 70 {
        match subsystem_offset.and_then(|offset| read_u16_le(prefix, offset)) {
            Some(2) => "application graphique",
            Some(3) => "application console",
            Some(1) => "pilote natif",
            _ => "sous-système inconnu",
        }
    } else {
        "en-tête optionnel tronqué"
    };

    (
        "Exécutable Windows PE".to_owned(),
        Some(format!(
            "{bitness} · {architecture} · {section_count} section(s) · {subsystem}"
        )),
    )
}

fn identify_elf(prefix: &[u8]) -> (String, Option<String>) {
    let bitness = match prefix.get(4) {
        Some(1) => "32 bits",
        Some(2) => "64 bits",
        _ => return ("En-tête ELF invalide".to_owned(), None),
    };
    let machine = match (prefix.get(5), prefix.get(18..20)) {
        (Some(1), Some(bytes)) => u16::from_le_bytes([bytes[0], bytes[1]]),
        (Some(2), Some(bytes)) => u16::from_be_bytes([bytes[0], bytes[1]]),
        _ => {
            return (
                "En-tête ELF tronqué ou endianness invalide".to_owned(),
                None,
            )
        }
    };
    let architecture = match machine {
        3 => "x86",
        40 => "ARM",
        62 => "x86-64",
        183 => "AArch64",
        _ => "architecture inconnue",
    };
    (
        "Binaire ELF".to_owned(),
        Some(format!("{bitness} · {architecture}")),
    )
}

fn is_mach_o(prefix: &[u8]) -> bool {
    matches!(
        prefix.get(..4),
        Some([0xfe, 0xed, 0xfa, 0xce])
            | Some([0xce, 0xfa, 0xed, 0xfe])
            | Some([0xfe, 0xed, 0xfa, 0xcf])
            | Some([0xcf, 0xfa, 0xed, 0xfe])
            | Some([0xca, 0xfe, 0xba, 0xbe])
            | Some([0xbe, 0xba, 0xfe, 0xca])
    )
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct DataBlob {
        size: u32,
        data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *const c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description: *mut *mut u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *const c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    struct LocalMemory(*mut c_void);

    impl Drop for LocalMemory {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn input_blob(bytes: &[u8]) -> Result<DataBlob, String> {
        let size = u32::try_from(bytes.len())
            .map_err(|_| "Les données dépassent la limite de Windows DPAPI.".to_owned())?;
        Ok(DataBlob {
            size,
            data: if bytes.is_empty() {
                ptr::null_mut()
            } else {
                bytes.as_ptr().cast_mut()
            },
        })
    }

    fn entropy_blob() -> DataBlob {
        DataBlob {
            size: super::DPAPI_ENTROPY.len() as u32,
            data: super::DPAPI_ENTROPY.as_ptr().cast_mut(),
        }
    }

    fn output_bytes(output: &DataBlob) -> Result<Vec<u8>, String> {
        if output.size > 0 && output.data.is_null() {
            return Err("Windows DPAPI a renvoyé un résultat vide inattendu.".to_owned());
        }
        if output.size == 0 {
            return Ok(Vec::new());
        }
        Ok(unsafe { std::slice::from_raw_parts(output.data, output.size as usize) }.to_vec())
    }

    pub(super) fn protect(bytes: &[u8]) -> Result<Vec<u8>, String> {
        let input = input_blob(bytes)?;
        let entropy = entropy_blob();
        let mut output = DataBlob {
            size: 0,
            data: ptr::null_mut(),
        };
        let succeeded = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        let output_memory = LocalMemory(output.data.cast());
        if succeeded == 0 {
            return Err(format!(
                "Windows DPAPI n’a pas pu chiffrer le fichier : {}",
                io::Error::last_os_error()
            ));
        }
        let result = output_bytes(&output);
        drop(output_memory);
        result
    }

    pub(super) fn unprotect(bytes: &[u8]) -> Result<Vec<u8>, String> {
        let input = input_blob(bytes)?;
        let entropy = entropy_blob();
        let mut output = DataBlob {
            size: 0,
            data: ptr::null_mut(),
        };
        let mut description = ptr::null_mut();
        let succeeded = unsafe {
            CryptUnprotectData(
                &input,
                &mut description,
                &entropy,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        let output_memory = LocalMemory(output.data.cast());
        let description_memory = LocalMemory(description.cast());
        if succeeded == 0 {
            return Err(format!(
                "Windows DPAPI n’a pas pu déchiffrer ce fichier avec ce compte Windows : {}",
                io::Error::last_os_error()
            ));
        }
        let result = output_bytes(&output);
        drop(description_memory);
        drop(output_memory);
        result
    }
}

#[cfg(not(windows))]
mod dpapi {
    pub(super) fn protect(_bytes: &[u8]) -> Result<Vec<u8>, String> {
        Err("Le chiffrement de fichiers DPAPI est disponible uniquement sous Windows.".to_owned())
    }

    pub(super) fn unprotect(_bytes: &[u8]) -> Result<Vec<u8>, String> {
        Err("Le déchiffrement de fichiers DPAPI est disponible uniquement sous Windows.".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_path(label: &str) -> std::path::PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after the Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gardian256-{label}-{}-{timestamp}.tmp",
            std::process::id()
        ))
    }

    #[test]
    fn analyzes_sha256_size_and_entropy_without_loading_the_whole_file() {
        let report = analyze_reader(Cursor::new(b"abc")).expect("analysis should succeed");
        assert_eq!(report.size_bytes, 3);
        assert_eq!(
            report.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!((report.entropy_bits_per_byte - 1.584_962_5).abs() < 0.000_001);

        let uniform = analyze_reader(Cursor::new((0..=255).collect::<Vec<_>>()))
            .expect("uniform byte distribution should analyze");
        assert!((uniform.entropy_bits_per_byte - 8.0).abs() < f64::EPSILON);
    }

    #[test]
    fn identifies_pe_architecture_without_executing_the_binary() {
        let mut bytes = vec![0u8; 256];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&3u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&0xf0u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[156..158].copy_from_slice(&3u16.to_le_bytes());

        let (detected_type, details) = identify_file_type(&bytes);
        assert_eq!(detected_type, "Exécutable Windows PE");
        assert_eq!(
            details.as_deref(),
            Some("PE32+ · x64 · 3 section(s) · application console")
        );
    }

    #[test]
    fn refuses_to_overwrite_an_existing_destination() {
        let destination = temporary_path("no-overwrite");
        fs::write(&destination, b"existing content").expect("existing file should be created");

        assert!(write_new_file(&destination, b"replacement").is_err());
        assert_eq!(
            fs::read(&destination).expect("existing file should remain"),
            b"existing content"
        );

        fs::remove_file(destination).expect("test file should be removed");
    }

    #[cfg(windows)]
    #[test]
    fn file_encryption_preserves_original_and_round_trips_a_copy() {
        let source = temporary_path("source");
        let encrypted = temporary_path("encrypted");
        let decrypted = temporary_path("decrypted");
        let original = b"private file contents";
        fs::write(&source, original).expect("source file should be created");

        encrypt_file(&source, &encrypted).expect("encryption should succeed");
        assert_eq!(fs::read(&source).expect("original should remain"), original);
        decrypt_file(&encrypted, &decrypted).expect("decryption should succeed");
        assert_eq!(
            fs::read(&decrypted).expect("decrypted copy should exist"),
            original
        );
        assert!(encrypt_file(&source, &encrypted).is_err());

        fs::remove_file(source).expect("source should be removed");
        fs::remove_file(encrypted).expect("encrypted copy should be removed");
        fs::remove_file(decrypted).expect("decrypted copy should be removed");
    }
}
