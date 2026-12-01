use fuzzor::solutions::{
    reporter::SolutionReporter,
    Solution,
    SolutionMetadata::{Crash, Differential, Timeout},
};

use async_trait::async_trait;
use octocrab::{models::repos::CommitAuthor, Octocrab};

/// A [`SolutionReporter`] that reports new solutions to a GitHub repository.
///
/// Solutions will be reported as an issue and the fuzz inputs are commited to the repository.
#[derive(Clone)]
pub struct GitHubRepoSolutionReporter {
    github: octocrab::Octocrab,
    repo: String,
    owner: String,
    ccs: Vec<String>,
}

impl GitHubRepoSolutionReporter {
    pub fn new(owner: &str, repo: &str, access_token: &str, ccs: Vec<String>) -> Self {
        Self {
            github: Octocrab::builder()
                .personal_token(access_token.to_string())
                .build()
                .unwrap(),
            repo: repo.to_string(),
            owner: owner.to_string(),
            ccs,
        }
    }
}

async fn upload_file_to_repo(
    github: &octocrab::Octocrab,
    owner: &str,
    repo: &str,
    msg: &str,
    file_path: &str,
    file_contents: &[u8],
) -> Result<octocrab::models::repos::Content, String> {
    Ok(github
        .repos(owner, repo)
        .create_file(file_path, msg, file_contents)
        .branch("main")
        .author(CommitAuthor {
            name: "fuzzor".to_string(),
            email: "363525382+fuzz-bot@users.noreply.github.com".to_string(),
            date: None,
        })
        .commiter(CommitAuthor {
            name: "fuzzor".to_string(),
            email: "363525382+fuzz-bot@users.noreply.github.com".to_string(),
            date: None,
        })
        .send()
        .await
        .map_err(|e| {
            if let octocrab::Error::GitHub {
                source,
                backtrace: _,
            } = e
            {
                format!("Could not create file in repo ({}): {}", file_path, source)
            } else {
                format!("Could not create file in repo ({}): {:?}", file_path, e)
            }
        })?
        .content)
}

fn truncate_stack_trace(stack_trace: &str, max_size: usize) -> &str {
    // If stack trace is already smaller than max_size, return it as-is
    if stack_trace.len() <= max_size {
        return stack_trace;
    }

    // Take the last max_size bytes
    let truncated = &stack_trace[stack_trace.len() - max_size..];

    // Find the first newline and skip everything before it (including the newline)
    match truncated.find('\n') {
        Some(pos) => &truncated[pos + 1..],
        None => truncated, // In case there are no newlines
    }
}

#[async_trait]
impl SolutionReporter for GitHubRepoSolutionReporter {
    async fn report_new_solution(
        &mut self,
        project: String,
        harness: String,
        solution: Solution,
    ) -> Result<(), String> {
        let test_case_path = format!(
            "solutions/{}/{}/solution-{}",
            project,
            harness,
            solution.id()
        );

        // Check if the this solution was already reported by checking if the input file exists in
        // the repo.
        //
        // TODO: this should be persisted locally, so we don't need to query github.
        if let Ok(content) = self
            .github
            .repos(&self.owner, &self.repo)
            .get_content()
            .path(&test_case_path)
            .r#ref("main")
            .send()
            .await
        {
            log::warn!(
                "Not reporting solution as it already exists: {}",
                content.items[0].path
            );
            return Ok(());
        }

        // Upload the solutions' input to the repository
        let input_url = upload_file_to_repo(
            &self.github,
            &self.owner,
            &self.repo,
            &format!(
                "[solutions] Upload input for {} solution={}",
                match solution.metadata() {
                    Crash(_) => "crashing",
                    Timeout(_) => "timeout",
                    Differential(_) => "differential",
                },
                solution.id(),
            ),
            &test_case_path,
            solution.input_bytes(),
        )
        .await?
        .html_url
        .unwrap();

        let flame_graph_url = match solution.metadata() {
            // Upload the flamegraph for timeouts
            Timeout(flamegraph) => upload_file_to_repo(
                &self.github,
                &self.owner,
                &self.repo,
                &format!("[flamegraphs] Upload flame graph for {} timeout", harness),
                &format!(
                    "flamegraphs/{}/{}/solution-{}.svg",
                    project,
                    harness,
                    solution.unique_id()
                ),
                flamegraph.as_bytes(),
            )
            .await?
            .html_url
            .unwrap(),
            _ => String::new(),
        };

        let label = match solution.metadata() {
            Crash(_) => String::from("Crash"),
            Timeout(_) => String::from("Timeout"),
            Differential(_) => String::from("Differential"),
        };

        // We include the base64 encoded input in the issue but only if it is less than 5KiB.
        let base64 = solution.input_base64();
        let base64 = if base64.len() > (5 * 1024) {
            String::from("Base64 encoded input exceeds 5KiB")
        } else {
            base64
        };

        // Open issue
        let issue_number = self.github
            .issues(&self.owner, &self.repo)
            .create(format!("{}: {} in `{}`", project, label, harness))
            .body(match solution.metadata() {
                Crash(stack_trace) | Differential(stack_trace) => format!(
                    "Deduplication key: {}\n\nTest case: {}\nBase64: \n```\n{}\n```\n\nStacktrace:\n ```\n{}```\n",
                    solution.id(), input_url, base64, truncate_stack_trace(stack_trace, 4096),
                ),
                Timeout(_) => format!(
                    "Deduplication key: {}\n\nTest case: {}\nBase64: \n```\n{}\n```\n\nFlame Graph: {}\n",
                    solution.id(),
                    input_url,
                    base64,
                    flame_graph_url,
                ),
            })
            .labels(vec![label])
            .assignees(self.ccs.clone())
            .send()
            .await
            .map_err(|e| format!("Could not create issue for new solution: {:?}", e))?
            .number;

        log::info!(
            "Reported solution ({}) to GitHub repo {}/{} (#{})",
            solution.id(),
            self.owner,
            self.repo,
            issue_number
        );
        Ok(())
    }
}
