# Policies on Releases and Secrets Management

This document lays out gittuf's policy on release support, as well as how
secrets are used and managed in the project's development.

## Release Policy

The latest release of gittuf is the only supported release. Support for a
release ends when a new release is published. We do not support older releases
or backport any fixes to them. To receive security fixes for gittuf, you must
update to the latest release.

You may find the latest release at https://github.com/gittuf/gittuf/releases.

If you build directly from `main`, the only supported commit is the latest one.

## Secrets Management

GitHub Secrets is used for managing and security secrets required in our CI
workflows.
