# Maintaining the GitHub Wiki

The Markdown in the main repository is the source of truth for generated pages. Edit the source document, not a generated copy. Use relative Markdown links between pages, including `.md` and optional heading fragments. Use unique filenames across directories. The build collects `docs/` (including the README, changelog and policies) plus the dashboard guide and each crate README under a distinct `Package-<directory>` page name. Start with [Home](../wiki/Home.md) and the [packet course](../wiki/Packet-Course.md). Local agent instructions are not public documentation.

## Build and review

```sh
cargo xtask wiki
```

Review `target/wiki/Home.md`, `Contents.md`, `_Sidebar.md` and `_Footer.md`. Links between pages target the GitHub Wiki, not a local web server. Source and image links point to `main`, so publish the matching repository revision first. The CI workflow also produces a `rscapy-wiki` artifact. Neither mechanism publishes automatically. For every documentation change, synchronize the reviewed pages by SSH after the source push, verify the remote Wiki commit and compare its checkout with the generated output. Include guides, benchmarks and package documentation; a CI artifact alone is not publication.

## Wiki-only files

The [Support RScapy](https://github.com/DraumVisker/RScapy/wiki/Support-RScapy) page (`Support-RScapy.md`) and its `support/` images live only in the Wiki repository. The generator reserves the page name and links to it from the sidebar. Never copy those files into the source repository, packages or CI artifact. Copy only reviewed generated pages into the Wiki checkout, never mirror with deletion. Verify that the Wiki-only files are unchanged after regeneration and review the published images after any intentional update.

## Publish on GitHub

1. A maintainer with repository admin access should enable **Settings → General → Features → Wikis** if disabled. On the **Wiki** tab, create and save the first page named `Home` if necessary.
2. Download the CI artifact for the reviewed revision or use `target/wiki/`. GitHub does not import a directory from the main branch automatically.
3. For manual publication, open **Wiki → New Page**. Use the filename without `.md` as the page title and paste the Markdown. Edit existing pages instead of creating duplicates. Use **Add a custom sidebar** and **Add a custom footer** for the special files. For bulk publication a maintainer needs separate authorization for the Wiki repository; the main repository's automation does not write there.
4. Check Home → Contents → a tutorial → its example. Open one screenshot, one source link and one section link. Review renamed or retired pages manually; the generator does not delete remote pages.

Keep historical design notes distinct from the current API reference. Never include private captures, access tokens, local configuration or unpublished security reports in public examples.
