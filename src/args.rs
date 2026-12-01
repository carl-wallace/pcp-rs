//! Command line arguments

use clap::Parser;

/// Command line arguments for `pcp-rs`
#[derive(Parser, Debug)]
#[command(arg_required_else_help(true))]
#[command(author, version, about = "", long_about = "")]
pub struct PcpArgs {
    // ------------------------------------------------------------------------------------------
    // Logging
    // ------------------------------------------------------------------------------------------
    /// Log output to the console
    #[clap(
        conflicts_with = "logging_config",
        help_heading = "Logging",
        long,
        short = 'c'
    )]
    pub log_to_console: bool,

    #[allow(rustdoc::bare_urls)]
    /// Full path and filename of YAML-formatted configuration file for log4rs logging mechanism.
    /// See https://docs.rs/log4rs/latest/log4rs/ for details.
    #[clap(
        conflicts_with = "log_to_console",
        help_heading = "Logging",
        long,
        short
    )]
    pub logging_config: Option<String>,

    /// Full path and name of the folder containing certificate artifacts. The folder will
    /// be recursively traversed in search of target file extensions.
    #[clap(help_heading = "Source Artifacts", long, short = 'x')]
    pub certs_folder: String,

    /// Full path and name of the folder containing CRL artifacts. The folder will
    /// be recursively traversed in search of target file extensions.
    #[clap(help_heading = "Source Artifacts", long, short = 'r')]
    pub crls_folder: Option<String>,

    /// Semi-colon delimited list of file extensions to ingest from the
    /// `source_folder`.
    #[clap(
        help_heading = "Source Artifacts",
        long,
        short = 'f',
        default_value = ".der;.crt;.cer;.pem"
    )]
    pub file_extensions: Option<String>,

    /// Full path and filename of the file containing JSON-formatted settings that govern
    /// preparation of generated artifacts.
    #[clap(help_heading = "Generated Artifacts", long, short)]
    pub generation_settings: Option<String>,

    /// Full path and filename of the file containing JSON-formatted settings that govern
    /// storage of generated artifacts
    #[clap(help_heading = "Generated Artifacts", long, short)]
    pub storage_settings: Option<String>,

    // ------------------------------------------------------------------------------------------
    // Turducken
    // ------------------------------------------------------------------------------------------
    /// Full path and name of the folder containing a set generated from `certs-folder` without a
    /// name suffix. When present, outer and alternate end entity certificates per
    /// draft-davidben-lamps-turducken-certs are generated instead of a new set, with alternates
    /// signed by the CA keys in this folder's `keys` folder.
    #[clap(
        help_heading = "Turducken",
        long,
        requires_all = ["turducken_outer_keys", "turducken_output"]
    )]
    pub turducken_alt_folder: Option<String>,

    /// Full path and name of the folder containing PKCS #12 files for the CAs in `certs-folder`,
    /// used to sign the outer certificates. The stock PKITS files require the `legacy_p12` feature.
    #[clap(help_heading = "Turducken", long, requires = "turducken_alt_folder")]
    pub turducken_outer_keys: Option<String>,

    /// Full path and name of the folder to receive the `outer` and `alternate` folders.
    #[clap(help_heading = "Turducken", long, requires = "turducken_alt_folder")]
    pub turducken_output: Option<String>,

    // ------------------------------------------------------------------------------------------
    // Certificate discovery
    // ------------------------------------------------------------------------------------------
    /// Full path and name of the folder containing a set generated from `certs-folder` without a
    /// name suffix. When present, end entity certificates that reference this set's end entity
    /// certificates per draft-ietf-lamps-certdiscovery are generated instead of a new set.
    #[clap(
        help_heading = "Certificate Discovery",
        long,
        requires_all = ["certdiscovery_outer_keys", "certdiscovery_output", "certdiscovery_base_uri"]
    )]
    pub certdiscovery_referenced_folder: Option<String>,

    /// Full path and name of the folder containing PKCS #12 files for the CAs in `certs-folder`,
    /// used to re-sign the referencing certificates. The stock PKITS files require the `legacy_p12`
    /// feature.
    #[clap(
        help_heading = "Certificate Discovery",
        long,
        requires = "certdiscovery_referenced_folder"
    )]
    pub certdiscovery_outer_keys: Option<String>,

    /// Full path and name of the folder to receive the `inclusion`, `uri` and `referenced` folders.
    #[clap(
        help_heading = "Certificate Discovery",
        long,
        requires = "certdiscovery_referenced_folder"
    )]
    pub certdiscovery_output: Option<String>,

    /// URI under which the `referenced` folder is published, which the certificates in the `uri`
    /// folder use to name their referenced certificates.
    #[clap(
        help_heading = "Certificate Discovery",
        long,
        requires = "certdiscovery_referenced_folder"
    )]
    pub certdiscovery_base_uri: Option<String>,
}
