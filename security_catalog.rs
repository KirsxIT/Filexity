pub struct ToolReference {
    pub name: &'static str,
    pub purpose: &'static str,
    pub url: Option<&'static str>,
    pub note: Option<&'static str>,
}

pub struct ToolCategory {
    pub name: &'static str,
    pub tools: &'static [ToolReference],
}

pub const CATEGORIES: &[ToolCategory] = &[
    ToolCategory {
        name: "Identification et métadonnées",
        tools: &[
            ToolReference {
                name: "file",
                purpose: "Identification de type par signature (file(1)).",
                url: Some("https://man7.org/linux/man-pages/man1/file.1.html"),
                note: None,
            },
            ToolReference {
                name: "TrID",
                purpose: "Identification de formats à partir de signatures.",
                url: Some("https://mark0.net/soft-trid-e.html"),
                note: None,
            },
            ToolReference {
                name: "ExifTool",
                purpose: "Lecture et gestion des métadonnées de nombreux formats.",
                url: Some("https://exiftool.org/"),
                note: None,
            },
            ToolReference {
                name: "pdfid / pdf-parser",
                purpose: "Inspection statique de structures et marqueurs PDF.",
                url: Some("https://github.com/DidierStevens/DidierStevensSuite"),
                note: Some("Analyser uniquement les documents autorisés."),
            },
        ],
    },
    ToolCategory {
        name: "Analyse statique et binaires",
        tools: &[
            ToolReference {
                name: "Ghidra",
                purpose: "Rétro-ingénierie et désassemblage de binaires.",
                url: Some("https://github.com/NationalSecurityAgency/ghidra"),
                note: Some("N’exécuter que dans un environnement isolé."),
            },
            ToolReference {
                name: "PEStudio",
                purpose: "Inspection statique d’exécutables Windows.",
                url: Some("https://www.winitor.com/"),
                note: None,
            },
            ToolReference {
                name: "Detect It Easy (DIE)",
                purpose: "Identification de formats, compilateurs et packers.",
                url: Some("https://github.com/horsicq/Detect-It-Easy"),
                note: None,
            },
            ToolReference {
                name: "JD-GUI",
                purpose: "Inspection et décompilation de bytecode Java.",
                url: Some("https://github.com/java-decompiler/jd-gui"),
                note: None,
            },
            ToolReference {
                name: "Procyon",
                purpose: "Suite de décompilation Java.",
                url: Some("https://github.com/mstrobel/procyon"),
                note: None,
            },
        ],
    },
    ToolCategory {
        name: "Extraction et investigation forensique",
        tools: &[
            ToolReference {
                name: "Bulk Extractor",
                purpose: "Extraction de caractéristiques et artefacts depuis des images.",
                url: Some("https://github.com/simsong/bulk_extractor"),
                note: Some("Travailler sur une copie acquise de façon autorisée."),
            },
            ToolReference {
                name: "Autopsy",
                purpose: "Plateforme d’investigation forensique numérique.",
                url: Some("https://www.autopsy.com/"),
                note: None,
            },
            ToolReference {
                name: "binwalk",
                purpose: "Identification et extraction d’éléments intégrés dans des fichiers.",
                url: Some("https://github.com/ReFirmLabs/binwalk"),
                note: Some("Extraire dans un environnement isolé."),
            },
            ToolReference {
                name: "FTK Imager",
                purpose: "Acquisition et consultation d’images forensiques.",
                url: Some("https://www.exterro.com/ftk-imager"),
                note: Some("Préserver l’original et vérifier les empreintes."),
            },
            ToolReference {
                name: "Volatility",
                purpose: "Analyse forensique de captures mémoire.",
                url: Some("https://github.com/volatilityfoundation/volatility3"),
                note: Some("Utiliser des captures obtenues avec autorisation."),
            },
        ],
    },
    ToolCategory {
        name: "Réseau et formats web",
        tools: &[
            ToolReference {
                name: "Wireshark",
                purpose: "Inspection de captures réseau hors ligne.",
                url: Some("https://www.wireshark.org/"),
                note: Some("Les captures peuvent contenir des données sensibles."),
            },
            ToolReference {
                name: "NetworkMiner",
                purpose: "Analyse forensique de captures réseau.",
                url: Some("https://www.netresec.com/?page=NetworkMiner"),
                note: Some("Traiter uniquement des captures autorisées."),
            },
            ToolReference {
                name: "CyberChef",
                purpose: "Transformations et décodages de données.",
                url: Some("https://github.com/gchq/CyberChef"),
                note: Some("Éviter de transmettre des données sensibles à un service web."),
            },
            ToolReference {
                name: "Burp Suite",
                purpose: "Inspection du trafic d’applications web.",
                url: Some("https://portswigger.net/burp"),
                note: Some("Tester uniquement des applications pour lesquelles tu es autorisé."),
            },
            ToolReference {
                name: "Xplico",
                purpose: "Reconstruction de sessions et contenus depuis des captures réseau.",
                url: Some("https://www.xplico.org/"),
                note: Some("Les captures peuvent contenir des données sensibles."),
            },
        ],
    },
    ToolCategory {
        name: "Utilitaires spécialisés",
        tools: &[
            ToolReference {
                name: "Hashcat",
                purpose: "Audit de résistance de mots de passe à partir de hashes.",
                url: Some("https://hashcat.net/hashcat/"),
                note: Some("Uniquement pour des hashes que tu possèdes ou es autorisé à auditer."),
            },
            ToolReference {
                name: "StegCracker",
                purpose: "Analyse stéganographique de fichiers image.",
                url: Some("https://github.com/Paradoxis/StegCracker"),
                note: Some("Uniquement sur des fichiers de laboratoire ou autorisés."),
            },
            ToolReference {
                name: "Kaitai Struct",
                purpose: "Spécification et génération de parseurs de formats binaires.",
                url: Some("https://kaitai.io/"),
                note: None,
            },
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_named_categories_and_secure_reference_links() {
        assert_eq!(CATEGORIES.len(), 5);
        let tools: Vec<_> = CATEGORIES
            .iter()
            .flat_map(|category| category.tools)
            .collect();
        assert!(tools.iter().any(|tool| tool.name == "Detect It Easy (DIE)"));
        assert!(!tools.iter().any(|tool| tool.name == "PEiD"));
        for category in CATEGORIES {
            assert!(!category.name.is_empty());
            assert!(!category.tools.is_empty());
            for tool in category.tools {
                assert!(!tool.name.is_empty());
                assert!(!tool.purpose.is_empty());
                if let Some(url) = tool.url {
                    assert!(url.starts_with("https://"));
                }
            }
        }
    }
}
