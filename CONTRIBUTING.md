# Contributing Guide

Contributions to gittuf can be of several types:
* changes to the [design document](/docs/design-document.md) or
  [gittuf Augmentation Proposals (GAPs)](/docs/gaps/README.md) stored in the
  `docs/` folder
* code changes for bug fixes, new features, documentation, and other
  enhancements to the implementation
* new issues or feature requests

[Join our community](https://github.com/gittuf/community/?tab=readme-ov-file#join-us)
to get started!

## Contributor Workflow

We ask that contributors review the currently open
[issues](https://github.com/gittuf/gittuf/issues) first. If there is an issue of
interest, we ask that you comment on the issue to check if it is currently being
worked on, to help avoid duplicate work being performed. Pull requests opened
for issues that already have a pull request opened or contributor already
assigned may be closed without further review or reviewed later.

When submitting changes to the gittuf docs or implementation, contributors must
open a GitHub pull request to the repository. If a proposed change is a
significant deviation from gittuf's [design document](/docs/design-document.md),
a [GAP](/docs/gaps/README.md) may be necessary. **When in doubt, contributors
are advised to file an issue in the repository for the
[maintainers](MAINTAINERS.txt) to determine the best way forward.** For issues
which are discussions or features, contributors must first propose their design
and implementation plans, instead of simply opening a pull request.

If it has been some time (e.g. a week) since the last comment or review by a
maintainer on your pull request or issue, please feel free to add a comment to
ask about the status of your contribution.

Maintainers may warn contributors about deviations from expected contribution
formats, practices, and adherence to this document. Contributors who repeatedly
ignore or reject changes may be banned from contributing to the project.

### Pull Requests

gittuf uses the NYU Secure Systems Lab [development
workflow](https://github.com/secure-systems-lab/lab-guidelines/blob/master/dev-workflow.md).
Pull requests must include tests for the changes in behavior they introduce.
They are reviewed by one or more [maintainers](MAINTAINERS.txt) and undergo
automated testing such as (but not limited to):
* Unit and build testing
* Static analysis using linters
* Developer Certificate of Origin (DCO) check

Pull requests should consist of a reasonable amount of commits, and maintainers
may ask contributors to squash and redo commits as needed to ensure gittuf's Git
history remains clean and legible. Most pull requests will only need one commit,
but larger changes may warrant multiple commits.

Pull request descriptions must adhere to the [pull request
template](https://github.com/gittuf/.github/blob/main/pull_request_template.md),
which autopopulates when opening a new pull request on GitHub's UI.

### Running Tests on Windows

gittuf's GPG support (`internal/signerverifier/gpg`) shells out to a `gpg`
binary, so `go test ./...` needs one resolvable on `PATH`. Windows doesn't
ship GnuPG by default, so you'll need one of:

* [Git for Windows](https://gitforwindows.org/), which bundles its own `gpg`
  under `Git\usr\bin`. If it isn't already on `PATH`, add that directory to
  your user or system `PATH` (this is what gittuf's own CI does).
* A standalone GnuPG install, such as [Gpg4win](https://www.gpg4win.org/).

## AI-based Contributions Policy

AI-based **code** contributions to gittuf are allowed, but must be of good
quality as is required with contributions made by humans. Regardless of the
origin of the changes you are submitting to gittuf, the following requirements
apply:

- **All** content submitted to gittuf is manually reviewed by the contributor.
- Changes are well-documented and reviewable by a maintainer.
- The contributor fully understands the content they are submitting.
- Changes do not infringe on copyright/trademarks/etc.

Contributors should always read gittuf's [design
document](/docs/design-document.md) as well as the official [gittuf
website](https://gittuf.dev) before making changes, as AI-generated
documentation may be incorrect, or of poor quality.

PR descriptions, discussions, comments, reviews, etc. must be of reasonable
quality, easy to read, and the contributor's own words. Text copied over from
LLMs verbatim tends to be overly verbose and difficult to parse. The maintainers
would like to discuss with **you**, not an LLM. Contributors who simply act as a
conduit between maintainers and an LLM will have their contributions rejected.

Low-quality contributions or outright "AI slop" reduce the amount of time
maintainers have to review other changes. These types of pull
requests/issues/etc. will be closed without further review.

## Dependencies Policy

As third-party dependencies vary in code quality compared to gittuf, and can
introduce issues, their use in gittuf is regulated by this policy. This policy
applies to all gittuf contributors and all third-party packages used in the
gittuf project.

### Policy

gittuf contributors must follow these guidelines when consuming third-party
packages:

- Only use third-party packages that are necessary for the functionality of
  gittuf.
- Use the latest version of all third-party packages whenever possible.
- Avoid using third-party packages that are known to have security
  vulnerabilities.
- Pin all third-party packages to specific versions in the gittuf codebase.
- Use a dependency management tool, such as Go modules, to manage third-party
  dependencies.

### Procedure

When adding a new third-party package to gittuf, maintainers must follow these
steps:

1. Evaluate the need for the package. Is it necessary for the functionality of
   gittuf?
2. Research the package. Is it well-maintained? Does it have a good reputation?
3. Choose a version of the package. Use the latest version whenever possible.
4. Pin the package to the specific version in the gittuf codebase.
5. Update the gittuf documentation to reflect the new dependency.

### Enforcement

This policy is enforced by the gittuf maintainers. Maintainers are expected to
review each other's as well as contributors' code changes to ensure that they 
comply with this policy.

### Exceptions

Exceptions to this policy may be granted by the gittuf TSC on a case-by-case
basis.

## Other Guidelines

Contributors to gittuf must abide by the project's
[code of conduct](https://github.com/gittuf/community/blob/main/CODE-OF-CONDUCT.md).
Any questions regarding the gittuf community's governance and code of conduct
may be directed to the project's
[Technical Steering Committee](https://github.com/gittuf/community/blob/main/TECHNICAL-STEERING-COMMITTEE.md).
