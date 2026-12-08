#!/usr/bin/env bash
# gittuf E2E Test: Tag Verification
set -euo pipefail

. "$(dirname "$0")/lib.sh"

verify_ref_go_git(){
    GITTUF_DEV=1 GITTUF_STORER=go-git $GITTUF_BIN verify-ref "$@"
}

# Every tag is verified with both storage backends.
assert_tag_passes(){
    assert_passes $GITTUF_BIN verify-ref "refs/tags/$1"
    assert_passes verify_ref_go_git "refs/tags/$1"
}

assert_tag_fails(){
    local MSG=$1 WANT=$2 TAG=$3
    assert_fails "$MSG" "$WANT" $GITTUF_BIN verify-ref "refs/tags/$TAG"
    assert_fails "$MSG (go-git)" "$WANT" verify_ref_go_git "refs/tags/$TAG"
}

# Tags are created unsigned unless a test signs them explicitly.
git_tag(){
    git -c tag.gpgsign=false tag "$@"
}

init_git_repo 2
setup_gittuf_basic

$GITTUF_BIN policy add-person -k ../keys/targets --person-ID 'authorized-user-2' --public-key ../keys/authorized2.pub
$GITTUF_BIN policy add-rule -k ../keys/targets --rule-name 'protect-releases' --rule-pattern "git:refs/tags/v*" --authorize authorized-user
$GITTUF_BIN policy add-rule -k ../keys/targets --rule-name 'protect-release-candidates' --rule-pattern "git:refs/tags/rc*" --authorize authorized-user --authorize authorized-user-2 --threshold 2
$GITTUF_BIN policy stage --local-only
$GITTUF_BIN policy apply --local-only

use_key authorized1
echo 'Hello, world!' > README.md
git add README.md
git commit -m 'Initial commit'
echo 'Hello, again!' >> README.md
git add README.md
git commit -m 'Update README.md'
$GITTUF_BIN rsl record main --local-only

# The RSL entry is the source of truth, so the tag object needs no signature.
git_tag -a v1 -m 'Unsigned release'
$GITTUF_BIN rsl record v1 --local-only
assert_tag_passes v1

# A signature from a key outside the policy is not considered.
git -c user.signingkey=../keys/unauthorized tag -s v2 -m 'Release signed by unauthorized key'
$GITTUF_BIN rsl record v2 --local-only
assert_tag_passes v2

git_tag v3
$GITTUF_BIN rsl record v3 --local-only
assert_tag_passes v3

git_tag -a v4 -m 'Tag pointing at a tree' 'HEAD^{tree}'
$GITTUF_BIN rsl record v4 --local-only
assert_tag_passes v4

blob=$(echo 'contents' | git hash-object -w --stdin)
git_tag -a v5 -m 'Tag pointing at a blob' "$blob"
$GITTUF_BIN rsl record v5 --local-only
assert_tag_passes v5

# Git resolves the empty tree even when it is not stored.
empty_tree=$(git hash-object -t tree --stdin </dev/null)
git_tag -a v6 -m 'Tag pointing at the empty tree' "$empty_tree"
$GITTUF_BIN rsl record v6 --local-only
assert_tag_passes v6

git_tag v7 "$empty_tree"
$GITTUF_BIN rsl record v7 --local-only
assert_tag_passes v7

git_tag -a v8 -m 'Tag pointing at a tag' v1
$GITTUF_BIN rsl record v8 --local-only
assert_tag_passes v8

# A trusted signature on the tag does not help when the RSL entry is untrusted.
use_key unauthorized
git -c user.signingkey=../keys/authorized1 tag -s v9 -m 'Release recorded by unauthorized key'
$GITTUF_BIN rsl record v9 --local-only
assert_tag_fails "tag recorded by unauthorized key" "verifying tag entry failed" v9
use_key authorized1

# Moving a tag without recording it fails, for both annotated and lightweight tags.
git_tag -f -a v1 -m 'Moved release' HEAD~1
assert_tag_fails "annotated tag moved without an RSL entry" "does not match latest RSL entry" v1
git_tag -f v3 HEAD~1
assert_tag_fails "lightweight tag moved without an RSL entry" "does not match latest RSL entry" v3

# Once recorded, every entry for the moved tags verifies, including older ones.
$GITTUF_BIN rsl record v1 --local-only
assert_tag_passes v1
$GITTUF_BIN rsl record v3 --local-only
assert_tag_passes v3

# With a threshold of 2, a reference authorization from a second person is needed.
$GITTUF_BIN attest authorize -k ../keys/authorized2 --create-rsl-entry --from-ref main refs/tags/rc1
git_tag -a rc1 -m 'Authorized release candidate'
$GITTUF_BIN rsl record rc1 --local-only
assert_tag_passes rc1

git_tag -a rc2 -m 'Release candidate without authorization'
$GITTUF_BIN rsl record rc2 --local-only
assert_tag_fails "tag without reference authorization" "verifying tag entry failed" rc2

# The person recording the tag cannot also count as its second approver.
$GITTUF_BIN attest authorize -k ../keys/authorized1 --create-rsl-entry --from-ref main refs/tags/rc3
git_tag -a rc3 -m 'Release candidate authorized by its recorder'
$GITTUF_BIN rsl record rc3 --local-only
assert_tag_fails "tag authorized by the person recording it" "verifying tag entry failed" rc3

print_result
