#!/usr/bin/env bash
# gittuf E2E Test: Multi-party approval
set -euo pipefail

. "$(dirname "$0")/lib.sh"

init_git_repo 2

setup_gittuf_basic

# Create an initial commit on main before any branch protection is active
echo 'Hello, world!' > README.md
git add README.md
git commit -m 'Initial commit'
$GITTUF_BIN rsl record main --local-only

# Add a second authorized person and require two approvals for main
$GITTUF_BIN policy add-person -k ../keys/targets --person-ID 'authorized-user-2' --public-key ../keys/authorized2.pub
$GITTUF_BIN policy add-rule -k ../keys/targets --rule-name 'protect-main' --rule-pattern git:refs/heads/main --authorize authorized-user --authorize authorized-user-2 --threshold 2
$GITTUF_BIN policy stage --local-only
$GITTUF_BIN policy apply --local-only

# authorized-user makes a change on a feature branch
git checkout -b feature
echo 'Multi-party change' >> README.md
git add README.md
git commit -m 'Add multi-party feature'
$GITTUF_BIN rsl record feature --local-only

# Only one approval exists, so the threshold of 2 is not met
assert_fails "one approval should not meet threshold of 2" "not enough approvals" $GITTUF_BIN verify-mergeable --base-branch main --feature-branch feature

# An approval signed by a key outside the policy must not count toward the threshold
if ! $GITTUF_BIN attest authorize -k ../keys/unauthorized --from-ref feature --create-rsl-entry main; then
    echo "NOTE: attestation with unauthorized key was refused when created"
fi
assert_fails "approval from unauthorized key should not count toward threshold" "not enough approvals" $GITTUF_BIN verify-mergeable --base-branch main --feature-branch feature

# Approval from the second authorized person meets the threshold
$GITTUF_BIN attest authorize -k ../keys/authorized2 --from-ref feature --create-rsl-entry main
assert_passes $GITTUF_BIN verify-mergeable --base-branch main --feature-branch feature

print_result
