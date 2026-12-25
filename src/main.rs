use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match gitler::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", gitler::format_cli_error(&error));
            ExitCode::FAILURE
        }
    }
}
