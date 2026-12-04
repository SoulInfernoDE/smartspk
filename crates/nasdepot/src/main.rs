//! Command line entry point of nasdepot.

mod store;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::builder::PossibleValuesParser;
use clap::parser::ValueSource;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use nasdepot::catalog::{Catalog, Reason, Source, read_package};
use nasdepot::config::{Beta, Config, LimitsConfig};
use nasdepot::doctor::{self, Mark};
use nasdepot::listen::{self, Listen};
use nasdepot::preview;
use nasdepot::report::{self, Checked, Format};
use nasdepot::server::{self, App};
use nasdepot::storage;
use nasdepot::watch::Watcher;
use nasdepot::{check, conn, i18n, sandbox, t};
use spk_format::{DeviceError, printable};

fn path_arg(name: &'static str, help: &str) -> Arg {
    Arg::new(name)
        .value_parser(value_parser!(PathBuf))
        .help(t!(help))
}

/// Addresses on the command line.
fn listen_value(text: &str) -> Result<Listen, String> {
    text.parse()
}

fn format_arg() -> Arg {
    Arg::new("format")
        .long("format")
        .value_parser(PossibleValuesParser::new(["text", "json", "github"]))
        .default_value("text")
        .help(t!("cli-format"))
}

/// Where the database is.
fn data_arg() -> Arg {
    path_arg("data", "cli-data")
        .long("data")
        .env("NASDEPOT_DATA")
}

fn config_arg() -> Arg {
    path_arg("config", "cli-config")
        .short('c')
        .long("config")
        .env("NASDEPOT_CONFIG")
}

/// Commands that work with the data folder.
fn storage_command(name: &'static str, help: &str) -> Command {
    Command::new(name)
        .about(t!(help))
        .arg(data_arg())
        .arg(config_arg())
}

fn release_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("package")
                .required(true)
                .help(t!("cli-release-package")),
        )
        .arg(
            Arg::new("version")
                .required(true)
                .help(t!("cli-release-version")),
        )
        .arg(Arg::new("arch").long("arch").help(t!("cli-release-arch")))
}

fn channel_arg() -> Arg {
    Arg::new("channel")
        .long("channel")
        .value_parser(PossibleValuesParser::new(
            nasdepot_db::Channel::ALL.map(nasdepot_db::Channel::name),
        ))
        .help(t!("cli-channel"))
}

/// Private feeds and their keys.
fn feed_command() -> Command {
    let name = || Arg::new("feed").required(true).help(t!("cli-feed-name"));
    let many = |name: &'static str, help: &str| {
        Arg::new(name)
            .long(name)
            .action(ArgAction::Append)
            .help(t!(help))
    };
    let packages = || {
        Arg::new("packages")
            .num_args(1..)
            .required(true)
            .help(t!("cli-release-package"))
    };
    let key = || Arg::new("key").required(true).help(t!("cli-feed-key-name"));
    Command::new("feed")
        .about(t!("cli-feed"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(storage_command("create", "cli-feed-create").arg(name()))
        .subcommand(storage_command("list", "cli-feed-list").arg(plain_format_arg()))
        .subcommand(
            storage_command("add", "cli-feed-add")
                .arg(name())
                .arg(packages()),
        )
        .subcommand(
            storage_command("remove", "cli-feed-remove")
                .arg(name())
                .arg(packages())
                .arg(
                    Arg::new("publish")
                        .long("make-public")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-feed-publish")),
                ),
        )
        .subcommand(
            storage_command("key", "cli-feed-key")
                .arg(name())
                .arg(key())
                .arg(many("from", "cli-token-from"))
                .arg(
                    Arg::new("days")
                        .long("days")
                        .value_parser(value_parser!(u32))
                        .help(t!("cli-feed-days")),
                ),
        )
        .subcommand(
            storage_command("revoke", "cli-feed-revoke")
                .arg(name())
                .arg(key()),
        )
}

/// Other servers whose releases are taken over.
fn source_command() -> Command {
    let name = || Arg::new("name").required(true).help(t!("cli-source-name"));
    let file = |name: &'static str, help: &str| path_arg(name, help).long(name);
    Command::new("source")
        .about(t!("cli-source"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            storage_command("add", "cli-source-add")
                .arg(name())
                .arg(
                    Arg::new("kind")
                        .long("kind")
                        .required(true)
                        .value_parser(PossibleValuesParser::new(["github", "forgejo", "gitea"]))
                        .help(t!("cli-source-kind")),
                )
                .arg(Arg::new("url").long("url").help(t!("cli-source-url")))
                .arg(
                    Arg::new("repository")
                        .long("repository")
                        .required(true)
                        .help(t!("cli-source-repository")),
                )
                .arg(
                    Arg::new("packages")
                        .long("package")
                        .action(ArgAction::Append)
                        .required(true)
                        .help(t!("cli-token-package")),
                )
                .arg(
                    Arg::new("files")
                        .long("files")
                        .default_value("*.spk")
                        .help(t!("cli-source-files")),
                )
                .arg(
                    Arg::new("prereleases")
                        .long("prereleases")
                        .value_parser(PossibleValuesParser::new([
                            "skip", "stable", "beta", "canary",
                        ]))
                        .default_value("skip")
                        .help(t!("cli-source-prereleases")),
                )
                .arg(
                    Arg::new("newest")
                        .long("newest")
                        .value_parser(value_parser!(u32).range(1..=30))
                        .default_value("3")
                        .help(t!("cli-source-newest")),
                )
                .arg(file("token-file", "cli-source-token"))
                .arg(file("ca-file", "cli-source-ca"))
                .arg(
                    Arg::new("networks")
                        .long("allow-network")
                        .action(ArgAction::Append)
                        .help(t!("cli-source-network")),
                )
                .arg(
                    Arg::new("reserved")
                        .long("allow-reserved")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-token-reserved")),
                ),
        )
        .subcommand(storage_command("list", "cli-source-list").arg(plain_format_arg()))
        .subcommand(
            storage_command("show", "cli-source-show")
                .arg(name())
                .arg(plain_format_arg()),
        )
        .subcommand(
            storage_command("check", "cli-source-check")
                .arg(Arg::new("name").help(t!("cli-source-name"))),
        )
        .subcommand(storage_command("forget", "cli-source-forget").arg(name()))
        .subcommand(storage_command("remove", "cli-source-remove").arg(name()))
}

/// Workflows of a CI.
fn identity_command() -> Command {
    let name = || {
        Arg::new("name")
            .required(true)
            .help(t!("cli-identity-name"))
    };
    let needed =
        |name: &'static str, help: &str| Arg::new(name).long(name).required(true).help(t!(help));
    let flag = |name: &'static str, help: &str| {
        Arg::new(name)
            .long(name)
            .action(ArgAction::SetTrue)
            .help(t!(help))
    };
    let many = |name: &'static str, long: &'static str, help: &str| {
        Arg::new(name)
            .long(long)
            .action(ArgAction::Append)
            .help(t!(help))
    };
    Command::new("identity")
        .about(t!("cli-identity"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            storage_command("add", "cli-identity-add")
                .arg(name())
                .arg(
                    needed("kind", "cli-identity-kind")
                        .value_parser(PossibleValuesParser::new(["github", "forgejo"])),
                )
                .arg(Arg::new("url").long("url").help(t!("cli-identity-url")))
                .arg(needed("repository", "cli-source-repository"))
                .arg(needed("repository-id", "cli-identity-repository-id"))
                .arg(needed("owner-id", "cli-identity-owner-id"))
                .arg(needed("workflow", "cli-identity-workflow"))
                .arg(needed("ref", "cli-identity-ref"))
                .arg(
                    Arg::new("environment")
                        .long("environment")
                        .default_value("")
                        .help(t!("cli-identity-environment")),
                )
                .arg(many("packages", "package", "cli-token-package").required(true))
                .arg(many("from", "from", "cli-token-from"))
                .arg(flag("self-hosted", "cli-identity-self-hosted"))
                .arg(flag("public", "cli-identity-public"))
                .arg(path_arg("ca-file", "cli-source-ca").long("ca-file"))
                .arg(many("networks", "allow-network", "cli-source-network"))
                .arg(
                    Arg::new("reserved")
                        .long("allow-reserved")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-token-reserved")),
                ),
        )
        .subcommand(storage_command("list", "cli-identity-list").arg(plain_format_arg()))
        .subcommand(storage_command("remove", "cli-identity-remove").arg(name()))
}

/// Statements about where packages come from.
fn attest_command() -> Command {
    let package = || {
        Arg::new("package")
            .required(true)
            .help(t!("cli-attest-package"))
    };
    Command::new("attest")
        .about(t!("cli-attest"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            storage_command("add", "cli-attest-add")
                .arg(path_arg("file", "cli-attest-file").required(true))
                .arg(path_arg("statement", "cli-attest-statement").required(true)),
        )
        .subcommand(storage_command("list", "cli-attest-list").arg(plain_format_arg()))
        .subcommand(
            storage_command("show", "cli-attest-show")
                .arg(
                    Arg::new("sha256")
                        .required(true)
                        .help(t!("cli-attest-sha256")),
                )
                .arg(
                    Arg::new("name")
                        .required(true)
                        .help(t!("cli-identity-name")),
                ),
        )
        .subcommand(
            storage_command("require", "cli-attest-require")
                .arg(package())
                .arg(
                    Arg::new("identity")
                        .long("identity")
                        .required(true)
                        .help(t!("cli-identity-name")),
                ),
        )
        .subcommand(storage_command("waive", "cli-attest-waive").arg(package()))
}

/// Who may do what over the network.
fn token_command() -> Command {
    let many = |name: &'static str, long: &'static str, help: &str| {
        Arg::new(name)
            .long(long)
            .action(ArgAction::Append)
            .help(t!(help))
    };
    Command::new("token")
        .about(t!("cli-token"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            storage_command("create", "cli-token-create")
                .arg(Arg::new("name").required(true).help(t!("cli-token-name")))
                .arg(
                    many("rights", "right", "cli-token-right")
                        .required(true)
                        .value_parser(PossibleValuesParser::new(nasdepot::token::RIGHTS)),
                )
                .arg(many("packages", "package", "cli-token-package").required(true))
                .arg(many("networks", "from", "cli-token-from"))
                .arg(
                    Arg::new("days")
                        .long("days")
                        .value_parser(value_parser!(u32))
                        .default_value("90")
                        .help(t!("cli-token-days")),
                )
                .arg(
                    Arg::new("reserved")
                        .long("allow-reserved")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-token-reserved")),
                ),
        )
        .subcommand(storage_command("list", "cli-token-list").arg(plain_format_arg()))
        .subcommand(
            storage_command("revoke", "cli-token-revoke")
                .arg(Arg::new("name").required(true).help(t!("cli-token-name"))),
        )
}

fn plain_format_arg() -> Arg {
    Arg::new("format")
        .long("format")
        .value_parser(PossibleValuesParser::new(["text", "json"]))
        .default_value("text")
        .help(t!("cli-plain-format"))
}

fn server_args(command: Command) -> Command {
    command
        .arg(data_arg())
        .arg(path_arg("folder", "cli-folder"))
        .arg(config_arg())
        .arg(
            Arg::new("listen")
                .long("listen")
                .value_parser(listen_value)
                .help(t!("cli-listen")),
        )
        .arg(
            Arg::new("public-url")
                .long("public-url")
                .help(t!("cli-public-url")),
        )
        .arg(
            Arg::new("public")
                .long("public")
                .action(ArgAction::SetTrue)
                .help(t!("cli-public")),
        )
}

fn cli() -> Command {
    let command = Command::new("nasdepot")
        .version(env!("CARGO_PKG_VERSION"))
        .about(t!("cli-about"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("language")
                .long("language")
                .global(true)
                .help(t!("cli-language")),
        )
        .subcommand(
            Command::new("lint")
                .about(t!("cli-lint"))
                .arg(
                    path_arg("files", "cli-lint-files")
                        .num_args(1..)
                        .required(true),
                )
                .arg(
                    Arg::new("strict")
                        .long("strict")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-lint-strict")),
                )
                .arg(format_arg()),
        )
        .subcommand(
            Command::new("inspect")
                .about(t!("cli-inspect"))
                .arg(path_arg("file", "cli-lint-files").required(true))
                .arg(format_arg()),
        )
        .subcommand(
            Command::new("explain")
                .about(t!("cli-explain"))
                .arg(Arg::new("code").help(t!("cli-explain-code"))),
        )
        .subcommand(
            Command::new("preview")
                .about(t!("cli-preview"))
                .arg(path_arg("folder", "cli-folder").required(true))
                .arg(
                    Arg::new("arch")
                        .long("arch")
                        .required(true)
                        .help(t!("cli-arch")),
                )
                .arg(
                    Arg::new("dsm")
                        .long("dsm")
                        .required(true)
                        .help(t!("cli-dsm")),
                )
                .arg(Arg::new("model").long("model").help(t!("cli-model")))
                .arg(
                    Arg::new("beta")
                        .long("beta")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-beta")),
                ),
        )
        .subcommand(server_args(Command::new("serve").about(t!("cli-serve"))))
        .subcommand(server_args(Command::new("doctor").about(t!("cli-doctor"))))
        .subcommand(
            Command::new("healthcheck")
                .about(t!("cli-healthcheck"))
                .arg(
                    Arg::new("listen")
                        .long("listen")
                        .value_parser(listen_value)
                        .help(t!("cli-listen")),
                )
                .arg(config_arg()),
        )
        .subcommand(
            storage_command("add", "cli-add")
                .arg(
                    path_arg("files", "cli-lint-files")
                        .num_args(1..)
                        .required(true),
                )
                .arg(channel_arg().default_value("stable")),
        )
        .subcommand(storage_command("list", "cli-list").arg(plain_format_arg()))
        .subcommand(
            release_args(storage_command("yank", "cli-yank")).arg(
                Arg::new("reason")
                    .long("reason")
                    .help(t!("cli-yank-reason")),
            ),
        )
        .subcommand(
            release_args(storage_command("move", "cli-move")).arg(channel_arg().required(true)),
        )
        .subcommand(feed_command())
        .subcommand(source_command())
        .subcommand(identity_command())
        .subcommand(attest_command())
        .subcommand(release_args(storage_command("unyank", "cli-unyank")))
        .subcommand(storage_command("waiting", "cli-waiting").arg(plain_format_arg()))
        .subcommand(
            release_args(storage_command("approve", "cli-approve"))
                .arg(
                    Arg::new("sha256")
                        .long("sha256")
                        .help(t!("cli-approve-sha256")),
                )
                .arg(channel_arg()),
        )
        .subcommand(release_args(storage_command("reject", "cli-reject")))
        .subcommand(token_command())
        .subcommand(
            storage_command("stats", "cli-stats")
                .arg(
                    Arg::new("package")
                        .long("package")
                        .help(t!("cli-release-package")),
                )
                .arg(
                    Arg::new("days")
                        .long("days")
                        .value_parser(value_parser!(u32))
                        .default_value("90")
                        .help(t!("cli-stats-days")),
                )
                .arg(plain_format_arg()),
        )
        .subcommand(storage_command("audit", "cli-audit").arg(plain_format_arg()))
        .subcommand(
            storage_command("move-database", "cli-move-database").arg(
                path_arg("to", "cli-move-database-to")
                    .long("to")
                    .required(true),
            ),
        )
        .subcommand(storage_command("verify", "cli-verify"))
        .subcommand(
            storage_command("backup", "cli-backup")
                .arg(path_arg("target", "cli-backup-target").required(true))
                .arg(
                    Arg::new("full")
                        .long("full")
                        .action(ArgAction::SetTrue)
                        .help(t!("cli-backup-full")),
                ),
        )
        .subcommand(
            storage_command("restore", "cli-restore")
                .arg(path_arg("source", "cli-restore-source").required(true)),
        )
        // Started by the program itself.
        .subcommand(Command::new("keeper").hide(true))
        .subcommand(Command::new("fetch").hide(true))
        .subcommand(Command::new("link").hide(true))
        .subcommand(Command::new("vouch").hide(true))
        .subcommand(
            Command::new("check").hide(true).arg(
                Arg::new("max-bytes")
                    .long("max-bytes")
                    .value_parser(value_parser!(u64))
                    .required(true),
            ),
        );
    #[cfg(feature = "mcp")]
    let command = command
        .subcommand(
            Command::new("mcp")
                .about(t!("cli-mcp"))
                .arg(
                    path_arg("root", "cli-mcp-root")
                        .long("root")
                        .action(ArgAction::Append)
                        .required(true),
                )
                .arg(
                    Arg::new("socket")
                        .long("socket")
                        .value_parser(listen_value)
                        .help(t!("cli-mcp-socket")),
                )
                .arg(
                    Arg::new("allow-user")
                        .long("allow-user")
                        .action(ArgAction::Append)
                        .value_parser(value_parser!(u32))
                        .help(t!("cli-mcp-user")),
                )
                .arg(
                    Arg::new("listen")
                        .long("listen")
                        .value_parser(listen_value)
                        .requires("tokens")
                        .conflicts_with("socket")
                        .help(t!("cli-mcp-listen")),
                )
                .arg(path_arg("tokens", "cli-mcp-tokens").long("tokens"))
                .arg(
                    Arg::new("public-url")
                        .long("public-url")
                        .requires("listen")
                        .help(t!("cli-mcp-url")),
                )
                .arg(
                    Arg::new("allow-from")
                        .long("allow-from")
                        .action(ArgAction::Append)
                        .value_parser(value_parser!(ipnet::IpNet))
                        .requires("listen")
                        .help(t!("cli-mcp-from")),
                ),
        )
        .subcommand(mcp_token_command())
        .subcommand(
            Command::new("mcp-connect")
                .about(t!("cli-mcp-connect"))
                .arg(path_arg("socket", "cli-mcp-connect-socket").required(true)),
        );
    command
}

/// Who may use MCP over the network.
#[cfg(feature = "mcp")]
fn mcp_token_command() -> Command {
    let tokens = || {
        path_arg("tokens", "cli-mcp-tokens")
            .long("tokens")
            .required(true)
    };
    let name = || Arg::new("name").required(true).help(t!("cli-token-name"));
    Command::new("mcp-token")
        .about(t!("cli-mcp-token"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("create")
                .about(t!("cli-token-create"))
                .arg(name())
                .arg(tokens())
                .arg(
                    Arg::new("days")
                        .long("days")
                        .value_parser(value_parser!(u32))
                        .default_value("90")
                        .help(t!("cli-token-days")),
                ),
        )
        .subcommand(
            Command::new("list")
                .about(t!("cli-token-list"))
                .arg(tokens()),
        )
        .subcommand(
            Command::new("revoke")
                .about(t!("cli-token-revoke"))
                .arg(name())
                .arg(tokens()),
        )
}

#[cfg(all(feature = "mcp", unix))]
fn mcp_token(args: &ArgMatches) -> Result<ExitCode, String> {
    use nasdepot::mcp_http;
    let Some((what, args)) = args.subcommand() else {
        return Ok(ExitCode::from(2));
    };
    let path = args.get_one::<PathBuf>("tokens").cloned();
    let path = path.unwrap_or_default();
    let name = || args.get_one::<String>("name").cloned().unwrap_or_default();
    match what {
        "create" => {
            let days = args.get_one::<u32>("days").copied().unwrap_or_default();
            let (secret, expires) = mcp_http::create(&path, &name(), days)?;
            let until = nasdepot::backup::readable_time(expires);
            let note = t!("token-created", until = until);
            let _ = writeln!(std::io::stderr(), "{note}");
            print(|out| writeln!(out, "{}", secret.reveal()))?;
        }
        "list" => {
            let all = mcp_http::entries(&path)?;
            print(|out| {
                for one in &all {
                    let name = spk_format::printable(&one.name);
                    let until = nasdepot::backup::readable_time(one.expires);
                    if one.revoked {
                        writeln!(out, "– {name}: {}", t!("token-revoked"))?;
                    } else if nasdepot::storage::now() >= one.expires {
                        writeln!(out, "– {name}: {}", t!("token-expired"))?;
                    } else {
                        writeln!(out, "✓ {name}: {}", t!("token-until", until = until))?;
                    }
                }
                Ok(())
            })?;
        }
        _ => {
            mcp_http::revoke(&path, &name())?;
            print(|out| writeln!(out, "✓ {}", t!("token-revoked")))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    i18n::init();
    // Before parsing, so that the help text is in the right language as well.
    let mut arguments = std::env::args().skip_while(|a| a != "--language");
    if let Some(language) = arguments.nth(1) {
        i18n::set_language(&language);
    }
    let matches = cli().get_matches();
    let result = match matches.subcommand() {
        Some(("lint", args)) => lint(args),
        Some(("inspect", args)) => inspect(args),
        Some(("explain", args)) => explain(args.get_one::<String>("code").map(String::as_str)),
        Some(("preview", args)) => preview_folder(args),
        Some(("serve", args)) => config(args).and_then(|config| serve(&config)),
        Some(("doctor", args)) => config(args).and_then(|config| examine(&config)),
        Some(("healthcheck", args)) => healthcheck(args),
        Some(("add", args)) => store::add(args),
        Some(("list", args)) => store::list(args),
        Some(("yank", args)) => store::withdraw(args, true),
        Some(("unyank", args)) => store::withdraw(args, false),
        Some(("move", args)) => store::move_release(args),
        Some(("feed", args)) => match args.subcommand() {
            Some(("create", args)) => store::create_feed(args),
            Some(("list", args)) => store::list_feeds(args),
            Some(("add", args)) => store::change_feed(args, true),
            Some(("remove", args)) => store::change_feed(args, false),
            Some(("key", args)) => store::create_key(args),
            Some(("revoke", args)) => store::revoke_key(args),
            _ => Ok(ExitCode::from(2)),
        },
        Some(("waiting", args)) => store::waiting(args),
        Some(("approve", args)) => store::decide(args, true),
        Some(("reject", args)) => store::decide(args, false),
        Some(("token", args)) => match args.subcommand() {
            Some(("create", args)) => store::create_token(args),
            Some(("list", args)) => store::list_tokens(args),
            Some(("revoke", args)) => store::revoke_token(args),
            _ => Ok(ExitCode::from(2)),
        },
        Some(("stats", args)) => store::stats(args),
        Some(("audit", args)) => store::audit(args),
        Some(("verify", args)) => store::verify(args),
        Some(("move-database", args)) => store::move_database(args),
        Some(("backup", args)) => store::make_backup(args),
        Some(("restore", args)) => store::restore(args),
        #[cfg(unix)]
        Some(("keeper", _)) => {
            log_to_stderr();
            Ok(nasdepot::keeper::run())
        }
        #[cfg(unix)]
        Some(("fetch", _)) => Ok(nasdepot::fetch::run()),
        #[cfg(unix)]
        Some(("link", _)) => Ok(nasdepot::link::run()),
        #[cfg(unix)]
        Some(("vouch", _)) => Ok(nasdepot::vouch::run()),
        #[cfg(unix)]
        Some(("identity", args)) => match args.subcommand() {
            Some(("add", args)) => store::add_identity(args),
            Some(("list", args)) => store::list_identities(args),
            Some(("remove", args)) => store::remove_identity(args),
            _ => Ok(ExitCode::from(2)),
        },
        #[cfg(unix)]
        Some(("attest", args)) => match args.subcommand() {
            Some(("add", args)) => store::attest(args),
            Some(("list", args)) => store::list_attestations(args),
            Some(("show", args)) => store::show_attestation(args),
            Some(("require", args)) => store::demand(args, true),
            Some(("waive", args)) => store::demand(args, false),
            _ => Ok(ExitCode::from(2)),
        },
        #[cfg(unix)]
        Some(("source", args)) => match args.subcommand() {
            Some(("add", args)) => store::add_source(args),
            Some(("list", args)) => store::list_sources(args),
            Some(("show", args)) => store::show_source(args),
            Some(("check", args)) => store::check_sources(args),
            Some(("forget", args)) => store::forget_source(args),
            Some(("remove", args)) => store::remove_source(args),
            _ => Ok(ExitCode::from(2)),
        },
        Some(("check", args)) => Ok(check::run(
            args.get_one::<u64>("max-bytes").copied().unwrap_or(0),
        )),
        #[cfg(feature = "mcp")]
        Some(("mcp", args)) => {
            log_to_stderr();
            let roots: Vec<PathBuf> = args
                .get_many::<PathBuf>("root")
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            let users: Vec<u32> = args
                .get_many::<u32>("allow-user")
                .into_iter()
                .flatten()
                .copied()
                .collect();
            #[cfg(unix)]
            if let Some(listen) = args.get_one::<Listen>("listen") {
                let nets = args.get_many::<ipnet::IpNet>("allow-from");
                let reach = nasdepot::mcp_http::Reach {
                    listen: listen.clone(),
                    public_url: args.get_one::<String>("public-url").cloned(),
                    tokens: args
                        .get_one::<PathBuf>("tokens")
                        .cloned()
                        .unwrap_or_default(),
                    allow_from: nets.into_iter().flatten().copied().collect(),
                };
                let done = nasdepot::mcp_http::run(&roots, &reach);
                return done.map_or_else(
                    |message| {
                        let _ = writeln!(std::io::stderr(), "nasdepot: {message}");
                        ExitCode::from(2)
                    },
                    |()| ExitCode::SUCCESS,
                );
            }
            match args.get_one::<Listen>("socket") {
                Some(socket) => nasdepot::mcp::run_socket(&roots, socket, &users),
                None => nasdepot::mcp::run(&roots),
            }
            .map(|()| ExitCode::SUCCESS)
        }
        #[cfg(all(feature = "mcp", unix))]
        Some(("mcp-token", args)) => mcp_token(args),
        #[cfg(feature = "mcp")]
        Some(("mcp-connect", args)) => args
            .get_one::<PathBuf>("socket")
            .map_or(Ok(()), |socket| nasdepot::mcp::connect(socket))
            .map(|()| ExitCode::SUCCESS),
        _ => Ok(ExitCode::from(2)),
    };
    result.unwrap_or_else(|message| {
        let _ = writeln!(std::io::stderr(), "nasdepot: {message}");
        ExitCode::from(2)
    })
}

/// Messages of nasdepot itself. Libraries only get a say when something is
/// wrong, because they also log what clients send.
fn log_to_stderr() {
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};
    use tracing_subscriber::util::SubscriberInitExt as _;
    let level = nasdepot::setting("LOG")
        .and_then(|value| value.into_string().ok())
        .and_then(|v| v.parse::<LevelFilter>().ok())
        .unwrap_or(LevelFilter::INFO);
    let targets = Targets::new()
        .with_default(LevelFilter::WARN.min(level))
        .with_target("nasdepot", level);
    let output = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()));
    tracing_subscriber::registry()
        .with(output.with_filter(targets))
        .init();
}

/// The configuration file, if there is one. The container image names a file
/// through the environment that need not exist; then the safe defaults apply. A
/// file named on the command line has to exist.
fn load_config(args: &ArgMatches) -> Result<Option<Config>, String> {
    let old = || nasdepot::setting("CONFIG").map(PathBuf::from);
    let Some(path) = args.get_one::<PathBuf>("config").cloned().or_else(old) else {
        return Ok(None);
    };
    let suggested = args.value_source("config") != Some(ValueSource::CommandLine);
    let gone = |path: &std::path::Path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    // A container started as before mounts the file under the name of smartspk.
    let old = PathBuf::from(path.to_string_lossy().replace("nasdepot", "smartspk"));
    let path = &if suggested && gone(&path) && !gone(&old) {
        old
    } else {
        path
    };
    let missing = gone(path);
    if suggested && missing {
        let path = spk_format::printable_path(path);
        let _ = writeln!(
            std::io::stderr(),
            "nasdepot: {}",
            t!("config-missing", path = path)
        );
        return Ok(None);
    }
    Config::load(path).map(Some)
}

fn config(args: &ArgMatches) -> Result<Config, String> {
    let mut config = load_config(args)?.unwrap_or_default();
    if let Some(folder) = args.get_one::<PathBuf>("folder") {
        config.folder.clone_from(folder);
    }
    take_data(args, &mut config);
    if let Some(listen) = args.get_one::<Listen>("listen") {
        config.listen.clone_from(listen);
    }
    if let Some(url) = args.get_one::<String>("public-url") {
        config.public_url = Some(url.clone());
    }
    config.public |= args.get_flag("public");
    let chosen =
        args.get_one::<String>("language").is_some() || nasdepot::setting("LANGUAGE").is_some();
    if let (false, Some(language)) = (chosen, &config.language) {
        i18n::set_language(language);
    }
    Ok(config)
}

fn take_data(args: &ArgMatches, config: &mut Config) {
    // What is on the command line counts, then the file, then the environment.
    let given = args.value_source("data") == Some(ValueSource::CommandLine);
    let old = || nasdepot::setting("DATA").map(PathBuf::from);
    if let Some(data) = args.get_one::<PathBuf>("data").cloned().or_else(old)
        && (given || config.data.is_none())
    {
        config.data = Some(data);
    }
}

fn absolute(path: &std::path::Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(path).map_err(|error| nasdepot::config::explain(path, &error))
}

/// Paths of SPK files; folders stand for the files in them.
fn lint(args: &ArgMatches) -> Result<ExitCode, String> {
    let format = Format::parse(args.get_one::<String>("format").map_or("", String::as_str));
    let limits = LimitsConfig::default();
    let checked: Vec<Checked> = args
        .get_many::<PathBuf>("files")
        .into_iter()
        .flatten()
        .map(|path| Checked::new(path, read_package(path, &limits)))
        .collect();
    print(|out| report::write(out, &checked, format))?;
    let (errors, warnings) = report::count(&checked);
    let failed = errors > 0 || (args.get_flag("strict") && warnings > 0);
    Ok(ExitCode::from(u8::from(failed)))
}

fn inspect(args: &ArgMatches) -> Result<ExitCode, String> {
    let Some(path) = args.get_one::<PathBuf>("file") else {
        return Ok(ExitCode::from(2));
    };
    let package = read_package(path, &LimitsConfig::default()).map_err(|reason| match reason {
        Reason::Archive(code) => t!(&format!("archive-{code}")),
        Reason::Unreadable(message) => message,
        _ => String::new(),
    })?;
    if args.get_one::<String>("format").map(String::as_str) == Some("json") {
        print(|out| writeln!(out, "{}", report::describe(&package)))?;
    } else {
        print(|out| report::write_inspect(out, &package))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn explain(code: Option<&str>) -> Result<ExitCode, String> {
    let language = i18n::language();
    match code {
        Some(code) if spk_format::CODES.contains(&code) => {
            print(|out| writeln!(out, "{code}: {}", i18n::finding_help(language, code)))?;
        }
        Some(code) => return Err(t!("explain-unknown", code = printable(code))),
        None => print(|out| {
            for code in spk_format::CODES {
                writeln!(out, "{code}: {}", i18n::finding_help(language, code))?;
            }
            Ok(())
        })?,
    }
    Ok(ExitCode::SUCCESS)
}

fn preview_folder(args: &ArgMatches) -> Result<ExitCode, String> {
    let get = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let folder = args
        .get_one::<PathBuf>("folder")
        .cloned()
        .unwrap_or_default();
    let device = preview::device(
        get("arch").unwrap_or_default(),
        get("dsm").unwrap_or_default(),
        get("model"),
        "enu",
        args.get_flag("beta"),
    )
    .map_err(|error| {
        let name = match error {
            DeviceError::Invalid("unique") => "model",
            DeviceError::Invalid(name) => name,
            DeviceError::Missing => "arch",
        };
        t!("device-invalid", name = name)
    })?;
    let catalog = Catalog::of_folder(&folder, &LimitsConfig::default(), &Catalog::default())?;
    let language = i18n::language();
    print(|out| {
        for verdict in preview::verdicts(&catalog, &device, Beta::Channel, language) {
            let mark = if verdict.reason.is_none() {
                '✓'
            } else {
                '–'
            };
            writeln!(
                out,
                "{mark} {} {} ({}): {}",
                printable(verdict.package.spk.package()),
                printable(verdict.package.spk.version()),
                printable(&verdict.package.file_name),
                verdict.reason.unwrap_or_else(|| t!("preview-offered"))
            )?;
        }
        for rejected in &catalog.rejected {
            let reason = rejected.describe(language);
            writeln!(
                out,
                "✗ {}: {}",
                spk_format::printable_path(&rejected.path),
                t!("preview-refused", reason = reason)
            )?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

fn examine(config: &Config) -> Result<ExitCode, String> {
    let results = doctor::examine(config);
    print(|out| {
        for (mark, text) in &results {
            let sign = match mark {
                Mark::Good => '✓',
                Mark::Note => '!',
                Mark::Bad => '✗',
            };
            writeln!(out, "{sign} {text}")?;
        }
        Ok(())
    })?;
    let failed = results.iter().any(|(mark, _)| *mark == Mark::Bad);
    Ok(ExitCode::from(u8::from(failed)))
}

/// Writes to standard output. A reader that went away is not an error.
fn print(write: impl FnOnce(&mut dyn Write) -> std::io::Result<()>) -> Result<(), String> {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    match write(&mut out).and_then(|()| out.flush()) {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => Err(error.to_string()),
        _ => Ok(()),
    }
}

fn serve(config: &Config) -> Result<ExitCode, String> {
    config.check()?;
    log_to_stderr();
    let folder = if config.folder.as_os_str().is_empty() {
        None
    } else {
        Some(absolute(&config.folder)?)
    };
    let data = config.data.as_deref().map(storage::prepare).transpose()?;
    let config = Config {
        folder: folder.clone().unwrap_or_default(),
        data: data.clone(),
        ..config.clone()
    };
    // Sockets are opened before the sandbox, which then forbids new ones. All
    // threads of the runtime start afterwards and inherit it.
    let mut sockets = Vec::new();
    for socket in listen::bind(&config.listen, config.socket_mode)? {
        let address = socket.address().map_err(|error| error.to_string())?;
        config.check_address(&address)?;
        sockets.push((socket, address));
    }
    let mut upload_sockets = Vec::new();
    let used = config.uploads.enabled || config.imports.enabled;
    if let (true, Some(listen)) = (used, &config.uploads.listen) {
        for socket in listen::bind(listen, config.socket_mode)? {
            let address = socket.address().map_err(|error| error.to_string())?;
            upload_sockets.push((socket, address));
        }
    }
    let mut metrics_sockets = Vec::new();
    if let Some(listen) = &config.metrics.listen {
        for socket in listen::bind(listen, config.socket_mode)? {
            let address = socket.address().map_err(|error| error.to_string())?;
            metrics_sockets.push((socket, address));
        }
    }
    // The keeper is started first, because the sandbox forbids that as well.
    #[cfg(unix)]
    let (source, keeper, intake) = nasdepot::keeper::Keeper::start(
        folder.as_deref(),
        data.as_deref(),
        &config.limits,
        &config.uploads,
        &config.imports,
        config.base_url(),
        &config.database,
    )?;
    #[cfg(not(unix))]
    let source = nasdepot::catalog::Direct(config.limits);
    let source: Box<dyn Source> = Box::new(source);
    let mut readable: Vec<PathBuf> = folder.iter().cloned().collect();
    readable.extend(data.as_deref().map(storage::blobs));
    for message in sandbox::enter(&readable).messages() {
        tracing::info!("{}", t!(message));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4)))
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async move {
        let limits = conn::Limits {
            connections: config.limits.connections,
            users: config.socket_users.clone(),
        };
        let polling = config.rescan_seconds.is_some();
        let mut listeners = Vec::new();
        for (socket, address) in sockets {
            listeners.push((socket.start().map_err(|error| error.to_string())?, address));
        }
        let mut upload_listeners = Vec::new();
        for (socket, address) in upload_sockets {
            tracing::info!("{}", t!("upload-listening", address = address));
            upload_listeners.push(socket.start().map_err(|error| error.to_string())?);
        }
        let mut metrics_listeners = Vec::new();
        for (socket, address) in metrics_sockets {
            tracing::info!("{}", t!("metrics-listening", address = address));
            metrics_listeners.push(socket.start().map_err(|error| error.to_string())?);
        }
        let counting = config.statistics.enabled;
        let app = App::new(config, source);
        #[cfg(unix)]
        if let Some(intake) = intake {
            app.accept_uploads(intake);
        }
        #[cfg(unix)]
        let observer = {
            let app = Arc::clone(&app);
            std::thread::spawn(move || {
                keeper.wait();
                app.keeper_lost();
            })
        };
        // Before the folder is read, so that no change falls in between.
        let places: Vec<PathBuf> = folder.iter().chain(&data).cloned().collect();
        let shown = places.first().cloned().unwrap_or_default();
        let mut watcher = Watcher::new(&shown, polling);
        watcher.follow(&places);
        let first = Arc::clone(&app);
        tokio::task::spawn_blocking(move || first.refresh())
            .await
            .map_err(|error| error.to_string())??;
        if counting {
            let reading = Arc::clone(&app);
            tokio::task::spawn_blocking(move || reading.read_totals())
                .await
                .map_err(|error| error.to_string())??;
            tokio::spawn(Arc::clone(&app).count_regularly());
        }
        tokio::spawn(Arc::clone(&app).watch(watcher));
        for (_, address) in &listeners {
            tracing::info!(
                "{}",
                t!(
                    "server-listening",
                    folder = spk_format::printable_path(&shown),
                    address = address
                )
            );
        }
        let listeners = listeners.into_iter().map(|(socket, _)| socket).collect();
        let feed = conn::serve(
            listeners,
            server::router(&app),
            limits.clone(),
            conn::shutdown_signal(),
        );
        let numbers = async {
            if !metrics_listeners.is_empty() {
                let limits = conn::Limits {
                    connections: 16,
                    users: limits.users.clone(),
                };
                let router = server::metrics_router(&app);
                let stop = conn::shutdown_signal();
                conn::serve(metrics_listeners, router, limits, stop).await;
            }
        };
        let uploads = async {
            if upload_listeners.is_empty() {
                return;
            }
            #[cfg(unix)]
            let routes = server::upload_router(&app);
            #[cfg(not(unix))]
            let routes = axum::Router::new();
            let stop = conn::shutdown_signal();
            conn::serve(upload_listeners, routes, limits.clone(), stop).await;
        };
        tokio::join!(feed, uploads, numbers);
        tracing::info!("{}", t!("server-stopping"));
        app.stopping();
        #[cfg(unix)]
        {
            let _ = tokio::task::spawn_blocking(move || {
                app.write_statistics();
                app.close();
            })
            .await;
            // It only has to finish what it is doing.
            for _ in 0..500 {
                if observer.is_finished() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        Ok(ExitCode::SUCCESS)
    })
}

trait ReadWrite: std::io::Read + Write {}
impl<T: std::io::Read + Write> ReadWrite for T {}

/// A plain HTTP request without any client library.
fn healthcheck(args: &ArgMatches) -> Result<ExitCode, String> {
    let configured = load_config(args)?.map(|config| config.listen);
    let target = args
        .get_one::<Listen>("listen")
        .cloned()
        .or(configured)
        .unwrap_or_default();
    let limit = Duration::from_secs(4);
    let ask = |stream: &mut dyn ReadWrite| -> std::io::Result<bool> {
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut status = [0u8; 12];
        stream.read_exact(&mut status)?;
        Ok(status.ends_with(b" 200"))
    };
    let check = || -> std::io::Result<bool> {
        match &target {
            Listen::Tcp(address) => {
                let mut address = *address;
                if address.ip().is_unspecified() {
                    address.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
                }
                let mut stream = std::net::TcpStream::connect_timeout(&address, limit)?;
                stream.set_read_timeout(Some(limit))?;
                stream.set_write_timeout(Some(limit))?;
                ask(&mut stream)
            }
            #[cfg(unix)]
            Listen::Unix(path) => {
                let mut stream = std::os::unix::net::UnixStream::connect(path)?;
                stream.set_read_timeout(Some(limit))?;
                stream.set_write_timeout(Some(limit))?;
                ask(&mut stream)
            }
            // Only systemd knows where its sockets are.
            _ => Err(std::io::ErrorKind::Unsupported.into()),
        }
    };
    match check() {
        Ok(true) => Ok(ExitCode::SUCCESS),
        Ok(false) => Ok(ExitCode::FAILURE),
        Err(error) => Err(error.to_string()),
    }
}
