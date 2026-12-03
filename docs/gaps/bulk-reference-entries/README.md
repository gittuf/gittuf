# Bulk Reference Entries in the RSL

## Metadata

* **Number:**
* **Title:** Bulk Reference Entries in the RSL
* **Implemented:** No
* **Withdrawn/Rejected:** No
* **Sponsors:** Paulo Gomes (pjbgf)
* **Related GAPs:** [GAP-2](/docs/gaps/2/README.md), [GAP-7](/docs/gaps/7/README.md)
* **Last Modified:** November 30, 2026

## Abstract

gittuf records every reference update as its own signed entry in the Reference
State Log (RSL). A push that updates several references therefore costs one
entry and one signing operation per reference. This GAP introduces the bulk
reference entry, a new RSL entry type that records several reference updates
under one signature, and extends annotation entries with `ref` qualifiers so
that a single update inside a bulk entry can be revoked on its own. Each update
in a bulk entry is still verified independently against the policy for its own
reference, so the change alters how updates are recorded and not what is
required to authorize them.

## Motivation

An RSL reference entry is one commit with one signature that describes one
reference. That is a good fit for a developer pushing a branch, and a poor one
for operations that naturally move several references together:

* a release that pushes a branch and its tag
* `git push --tags` or `git push --all`
* an atomic push (`git push --atomic`) that must land in full or not at all
* a mirror or import that brings in hundreds or thousands of references
* a forge recording a push on behalf of its users (see
  [GAP-2](/docs/gaps/2/README.md)), where every received push may carry several
  reference update commands

For these, the per-reference model has three costs.

**Signing.** Every entry is signed separately. For a developer with a hardware
token this is one touch per reference. For a service that signs with a KMS or
HSM it is one remote call per reference, which puts a round trip per reference
on the push path. A Sigstore signature is heavier still, as each one involves a
certificate and a transparency log entry.

**Objects and log length.** Each entry is a commit carrying its own header and
signature. Every RSL walk reads and parses one object per entry, and checks its
number against its parent. A push of 500 tags adds 500 objects that every later
verification of an unrelated branch has to walk past.

**Atomicity of the record.** Several entries cannot express that the updates
they describe happened together. Recording them one at a time also opens a
window in which the process can fail part way, leaving the RSL describing some
of a push and not the rest.

A bulk reference entry records the whole set once: one object, one signature,
one entry number.

## Specification

### Entry Format

A bulk reference entry is an RSL entry, stored like every other entry as a
signed commit on `refs/gittuf/reference-state-log` whose tree is the empty tree.
Its commit message has the following structure.

```
RSL Bulk Reference Entry

<ref 1>: <target ID 1>
<ref 2>: <target ID 2>
...

number: <number>
custom.<namespace>/<name>: <value>
```

For example:

```
RSL Bulk Reference Entry

refs/heads/release-1.2: 9e37b2f8b9d5b0e1cc2f2c2a6a4b1f9c7b5e0d31
refs/tags/v1.2.0: 4a2f1b9c7e5d3a8b6c4f2e1d0b9a8c7f6e5d4c3b

number: 7
```

The following rules apply to the format. Unless stated otherwise they are
enforced by both the writer and the parser, and therefore by every verifier.

1. The header line is exactly `RSL Bulk Reference Entry`, followed by one blank
   line.
1. The body is one line per reference update. The key is the reference name and
   the value is the target ID, separated by the first colon on the line. Git
   reference names cannot contain a colon, so the split is unambiguous.
1. A reference name MUST be fully qualified (begin with `refs/`), MUST NOT have
   surrounding whitespace, and MUST NOT contain a colon, a space, or an ASCII
   control character.
1. A reference name MUST NOT be in the `refs/gittuf/` namespace. Updates to the
   policy, policy staging, and attestations references keep their own
   individual entries. See [Ordering With gittuf
   References](#ordering-with-gittuf-references).
1. A reference name MUST be unique within the entry. An entry that lists the
   same reference twice is invalid.
1. A target ID MUST be a full object ID in the repository's object format, as
   for a reference entry.
1. An entry MUST contain at least one update and MUST NOT contain more than
   4,096. A writer with more updates to record MUST split them across several
   bulk entries.
1. The update lines are followed by exactly one blank line and then the
   `number` line. The number is mandatory for this entry type and MUST be
   greater than zero. A bulk entry cannot be written in the legacy unnumbered
   form.
1. Custom fields, as defined in [GAP-7](/docs/gaps/7/README.md), MAY follow the
   `number` line. Any other key after the `number` line makes the entry
   invalid.
1. A parser MUST reject an entry that violates any of these rules. Unlike the
   existing entry types, which skip keys they do not recognize, a bulk entry
   has no optional or ignorable content other than custom fields.

Writers SHOULD NOT record a bulk entry for a single update, and SHOULD record a
plain reference entry instead. Parsers MUST nonetheless accept a bulk entry with
one update.

### Semantics

A bulk reference entry is **one entry** for the purposes of the RSL's structure:

* it is one commit in the RSL's hash chain, with one parent
* it consumes one entry number, which follows the same rule as every other
  entry (one more than its parent's)
* it carries one signature, which covers every update it lists

It is **several reference updates** for the purposes of verification. A reader
expands a bulk entry into one reference update per line. Each expanded update
behaves exactly as a reference entry for that reference with that target would,
and carries the bulk entry's ID, number, signature, and custom fields.

The updates in one entry are simultaneous. Because a reference appears at most
once per entry, the listed order carries no meaning for any single reference.
Where a workflow needs a total order across references, such as finding the
first update that made a commit reachable, updates are taken in listed order.

#### Identity of a Reference Update

Before this GAP an RSL entry ID identified exactly one reference update. With
bulk entries it no longer does. The identity of a reference update is the pair
**(entry ID, reference name)**. The uniqueness rule above is what makes that
pair a key.

Everything that stores or exchanges a reference to "the update" MUST use the
pair when the entry may be a bulk entry. This affects:

* annotation entries, through `ref` qualifiers (below)
* propagation entries, whose `upstreamEntryID` may name a bulk entry in the
  upstream repository. The upstream reference named by the propagation
  directive completes the pair
* any cache that remembers a verified entry
* command line and API inputs that take an entry ID together with a reference,
  such as verifying a reference from a given entry

Indexes that only ever point at updates to `refs/gittuf/*` references, such as
the persistent cache's policy and attestations indexes, are unaffected, because
those updates cannot appear in a bulk entry.

#### Verification

Verification of a reference `X` treats an expanded update for `X` exactly as it
treats a reference entry for `X`:

1. The applicable policy and attestations states are those in force at the bulk
   entry's position in the RSL. Every update in the entry shares them.
1. The entry's signature MUST be from a principal authorized, under that
   policy, for `X`. Where the policy requires a threshold above one, the
   reference authorization attestation is looked up for `X` and the update's
   own old and new targets, as today, and the entry's signature counts once
   towards the threshold for `X`.
1. File rules, tag rules, and global rules such as the force push rule are
   evaluated for `X` using the update's target and the previous unskipped
   update for `X`, which by the uniqueness rule is always in an earlier entry.

Validity is **per update**. Verifying `X` evaluates only the update for `X`. A
bulk entry whose signer is authorized for `refs/heads/a` and not for
`refs/heads/b` yields a valid update for `a` and an invalid update for `b`. The
signer of a bulk entry MUST therefore be authorized for every reference in it
for the entry to be valid as a whole, and writers SHOULD check this before
signing.

A verifier MAY reuse the result of the cryptographic signature check on an
entry across the updates it expands into. It MUST NOT reuse an authorization
decision made for one reference for another.

#### Annotation Qualifiers

An annotation entry lists the IDs of the entries it applies to. This GAP adds
an optional `ref` line that qualifies the `entryID` line it follows.

```
RSL Annotation Entry

entryID: <RSL entry ID 1>
ref: <ref name>
ref: <ref name>
entryID: <RSL entry ID 2>
...
skip: <true/false>
number: <number>
custom.<namespace>/<name>: <value>
-----BEGIN MESSAGE-----
<message>
------END MESSAGE------
```

* One or more `ref` lines MAY follow an `entryID` line. They apply to that
  entry ID only. To qualify several updates in the same bulk entry, the `ref`
  line is repeated and the entry ID is not.
* An entry ID with no `ref` lines is referred to as a whole. The annotation
  applies to every update in it.
* An entry ID with `ref` lines is referred to only for the listed references.
  The annotation applies to those updates and to no others in that entry.
* A `ref` line before the first `entryID` line, or after the `skip` line, makes
  the annotation invalid. A qualifier is subject to the same reference name
  rules as an update line.
* A writer MUST NOT list the same entry ID more than once when it carries
  qualifiers.

Qualifiers are valid only against bulk reference entries. A writer MUST verify,
before signing, that every qualified entry ID is a bulk entry and that every
qualifier names a reference that entry updates.

A reader cannot assume a writer did so. When reading:

* A qualifier that names a reference the bulk entry does not update applies to
  nothing. It does not widen the annotation to the whole entry and does not
  make the annotation invalid.
* A qualifier on an entry that is **not** a bulk entry MUST be ignored, and the
  annotation applies to that entry as a whole. This is the behavior of every
  client released before this GAP, so old and new clients reach the same
  decision for a log that contains no bulk entries.

Skips remain monotonic. An update is skipped if any skip annotation applies to
it, whether qualified or not, and nothing un-skips it. Several annotations on
the same bulk entry therefore compose as a union:

| Annotations on a bulk entry updating `A` and `B` | Result |
| ------------------------------------------------ | ------ |
| skip qualified to `A` | `A` skipped, `B` in force |
| skip qualified to `A`, then skip of the whole entry | `A` and `B` skipped |
| skip of the whole entry, then any further skip | `A` and `B` skipped, the later one is a no-op |
| skip qualified to `C` | nothing skipped |

Tooling that skips on behalf of one reference, such as the automated skip after
a history rewrite, MUST emit qualified annotations when the entry is a bulk
entry, so that the other updates in it are unaffected.

#### Recovery

The recovery workflow is unchanged and operates per reference. An invalid
update inside a bulk entry is revoked with a qualified skip annotation, and the
fix is a later update for the same reference whose target is tree-same as the
last good state. The fix, the invalid update, and any intermediate updates that
also need skipping MAY each be a plain reference entry or an update inside a
bulk entry. The other updates in those bulk entries are not involved.

#### Ordering With gittuf References

The policy and attestations in force for an entry are found by walking back
from it to the latest entries for `refs/gittuf/policy` and
`refs/gittuf/attestations`. Excluding the gittuf namespace from bulk entries
keeps that lookup a question about whole entries, and means a single entry can
never both change the policy and be subject to it.

When a writer records, in one operation, updates to gittuf references together
with other references, it MUST record them in this order:

1. `refs/gittuf/policy-staging`, as its own reference entry
1. `refs/gittuf/policy`, as its own reference entry
1. `refs/gittuf/attestations`, as its own reference entry
1. every other reference, as one bulk entry (or a plain reference entry if
   only one remains)

Attestations come before the bulk entry because an authorization attestation
has to precede the update it authorizes to be found by the verifier. The policy
comes first so that the outcome of a mixed push is deterministic: the remaining
updates are verified against the policy the same push established.

#### Propagation and Reconciliation

Propagation entries are not changed and are never bulk. A propagation entry
continues to record one reference, and its `upstreamEntryID` is resolved in the
upstream repository together with the upstream reference from the directive.

When a local RSL has diverged from its remote and local entries are replayed on
top of the remote's, a bulk entry is replayed as one bulk entry with the same
updates and custom fields. The set of references used to detect a conflict
includes every reference in the bulk entry. Replayed entries receive new IDs, so
an annotation that is replayed after an entry it refers to MUST be rewritten to
the new ID, with its qualifiers carried over.

### Limits

| Limit | Value |
| ----- | ----- |
| Updates per bulk entry | 1 to 4,096 |
| `ref` qualifiers per entry ID in an annotation | at most 4,096 |

### Tooling

`gittuf rsl log` MUST show every update in a bulk entry and MUST show skip
status per update, as one entry can be partly skipped. Verification errors for
an update inside a bulk entry MUST name the reference as well as the entry ID.

The library gains an API that records several reference updates at once.
gittuf's transport records one bulk entry for a push that updates more than one
non-gittuf reference, subject to the rollout described under [Backwards
Compatibility](#backwards-compatibility).

## Reasoning

### Why a new entry type

Three alternatives were considered.

*Keep one entry per reference and make signing cheaper.* Batching or caching
signatures does not reduce the number of objects, and it moves the problem into
each signing backend. It also does nothing for atomicity.

*Extend the reference entry with repeated `ref` and `targetID` lines.* What a
released client does with such an entry depends on its version. Recent
releases, v0.16.0 and v0.18.0 among them, parse a reference entry as a state
machine and reject a repeated key. Older ones, v0.8.1 among them, keep the last
value they see for each key and ignore what they do not understand. Those
clients would read the entry as a single update to the last listed reference
and silently miss the rest. That is a misread, not a failure, and for a
security log a misread is the worst outcome available.

*Sign a tree or blob that lists the updates.* This costs additional objects per
entry, which is the cost [GAP-7](/docs/gaps/7/README.md) set out to avoid, and
makes an entry unreadable with `git cat-file` alone.

A new header is the only option where an old client cannot mistake the entry
for something it understands.

### Why this exact shape

The format is designed around what released clients do with it.

* gittuf v0.9.0 and later reject an entry whose header they do not recognize.
* gittuf v0.8.1 and earlier route every header other than the annotation header
  into the reference entry parser. That parser ignores keys it does not know,
  and fails on any body line that has no colon.

For the second group, a body of `<ref>: <target>` lines followed directly by
`number:` would parse successfully as a reference entry with an empty reference
name and a zero target. The blank line between the updates and the number is
there to prevent this: it is a body line without a colon, so those clients fail.
Making the number mandatory is what guarantees the blank line is always present.

Using the reference name as the key, in place of `ref`/`targetID` pairs, keeps
an entry compact and makes each update a single line that cannot be torn apart.
Reserved keys cannot collide with it because a reference name must begin with
`refs/`.

### Why strict parsing

The existing entry types tolerate unknown keys, which is what allowed custom
fields to be added without breaking old clients. It is also why the repeated
key alternative above was unsafe. A bulk entry starts strict so that any future
extension to it is a visible failure in a client that predates the extension.
Custom fields are the single exception, as they are defined never to influence
verification.

### Why validity is per update

The alternative is all or nothing: one unauthorized update invalidates the whole
entry. That has some appeal for an entry that represents an atomic push. It was
rejected because it couples references that gittuf otherwise verifies in
isolation. Verifying `refs/heads/main` would require evaluating the policy,
attestations, and file rules for every other reference in every bulk entry in
range, which removes the performance benefit and lets a problem on an unrelated
reference block verification of `main`. Recovery would also stop being per
reference. Per update validity keeps the invariant that verifying `X` depends
only on updates to `X` and on gittuf's own references.

### Why gittuf references are excluded

Allowing `refs/gittuf/policy` in a bulk entry raises a question with no good
answer: does the new policy apply to its sibling updates? Either answer makes
the result depend on line order inside one signed object, and every component
that locates policy by entry (the searcher, the persistent cache, controller
verification in multi-repository setups) would have to learn about partial
entries. The updates in question are infrequent, so there is little to gain.

This was discussed on the prototype pull request. The maintainers' preference
was to avoid bulk entries for `refs/gittuf/*` and to define a priority between
those references and the bulk entry for a mixed push, which is the ordering this
GAP specifies.

### Why cap the number of updates

A bulk entry is never more expensive than the same updates recorded one by one:
it is fewer bytes and fewer objects. The cap is therefore not a performance
measure, and the measurements below show no time cost that needs one. It does
two things. It bounds the memory a reader commits to one object that it has not
yet verified, since an entry is loaded whole while a run of separate entries is
read one at a time. And it bounds the blast radius of one signature and one
unqualified skip. Splitting costs a writer one extra signature per 4,096
references, which is negligible next to the alternative of one per reference.

The cap counts updates, not bytes, so it bounds memory only together with the
length of reference names. It is also part of the format: a reader that
enforces it rejects larger entries, so raising it later is a compatibility
break of the same kind as introducing the entry type.

Entries produced by splitting are written to the RSL locally and published by a
single update of the RSL reference, so splitting does not weaken the atomicity
of what is published.

The value is a proposal. It is large enough that ordinary multi-reference
pushes never split, and a first push of 20,000 references needs five entries
and so five signatures. An entry of that size with typical reference names is
about 300 kB. The measurements below show that a smaller limit buys nothing
and that a larger one would save well under a second on such a push.

### Why qualifiers on a plain entry are ignored

An annotation is the one place where this GAP changes an entry type that old
clients already read. Old clients ignore `ref` lines in an annotation and skip
the whole entry. If new clients instead honored a qualifier against a plain
entry, an annotation qualified with a reference the entry does not record would
skip the entry for old clients and not for new ones. Two correct clients would
then disagree about the state of a log that contains no bulk entry at all.
Ignoring the qualifier keeps them in agreement, and the direction it errs in,
skipping, is the conservative one.

### Questions raised in review

* *Could a bulk entry for ordinary references be a problem for some projects?*
  Only through the compatibility impact below. Authorization is unchanged, so
  a project sees the same verification outcomes it would have seen with one
  entry per reference.
* *Should an annotation repeat the entry ID per reference?* No. The `ref` line
  is repeated under one `entryID` line.
* *What if a qualifier names a reference that is not in the bulk entry?* The
  writer refuses to create the annotation. A reader that meets one treats the
  qualifier as applying to nothing.
* *Can a fix entry be a bulk entry?* Yes, see [Recovery](#recovery).

## Performance and Resilience

The figures in this section come from the prototype. Each is a single run on
one development machine and run to run variation was large: the same cold walk
took between 10 and 18 seconds. They show orders of magnitude, not precise
ratios. The reference implementation runs one or more Git subprocesses per
entry it writes or loads, and that dominates the comparison. An implementation
with a different object store would see smaller ratios.

**Signing** drops from one operation per reference to one per 4,096 references.
This is the dominant saving wherever a signature involves a person, a hardware
token, or a network call. The figures below use an in-process test key, which
understates it.

**Writing, loading, and storage.** The table records the same 2,048 signed
updates as entries of different sizes. The cold walk searches the whole log for
a reference that only the first entry records, with nothing cached.

| Updates per entry | Entries | Write | Cold walk | Packed size |
| ----------------: | ------: | ----: | --------: | ----------: |
| 1 (reference entries) | 2,048 | 17.3 s | 9.8 s | 480 kB |
| 8 | 256 | 2.2 s | 1.2 s | 114 kB |
| 64 | 32 | 0.29 s | 0.16 s | 72 kB |
| 1,024 | 2 | 0.03 s | 0.02 s | 58 kB |

Cost follows the number of entries, not the number of updates. Once entries are
in the process cache the difference disappears: the same walk takes one to two
milliseconds for every row, so expanding a bulk entry into per-update views is
not a measurable cost at these sizes.

**Verification.** A reference that is not part of a bulk entry walks past it at
the cost of one object, however many updates it holds. The table verifies
`refs/heads/main` from the start of the RSL after 32 pushes, each of which
updates `main` and a number of other branches. Entries were already in the
process cache, so this excludes the loading cost shown above.

| References per push | Recorded as | Entries | Verify `main` |
| ------------------: | ----------- | ------: | ------------: |
| 16 | reference entries | 514 | 1.34 s |
| 16 | bulk entries | 34 | 0.43 s |
| 64 | reference entries | 2,050 | 4.18 s |
| 64 | bulk entries | 34 | 0.36 s |

With separate entries the cost of verifying one reference grows with activity
on every other reference. With bulk entries it does not. Verifying only the
latest entry took about 30 ms in every case, and with the persistent cache
populated the full verification took 0.3 to 0.4 seconds in every case.

**A single large entry.** Parsing is linear in the number of updates, at
roughly a third of the per-update cost of a separate reference entry. Loading
one entry and walking past it costs:

| Updates in the entry | Message size | Cold load | Allocated | Each later walk |
| -------------------: | -----------: | --------: | --------: | --------------: |
| 1,024 | 76 kB | 11 ms | 0.9 MB | 0.1 MB |
| 10,000 | 740 kB | 15 ms | 6.7 MB | 1.1 MB |
| 100,000 | 7.4 MB | 62 ms | 62 MB | 11 MB |

The last two rows are above the proposed cap. They show that time is not the
concern with a large entry. Memory is: the whole entry is held at once, and the
prototype allocates a view per update on every walk that passes it.

**A first push of 20,000 references.** This is the case the cap affects most:
a repository adopting gittuf, or a mirror, records every reference at once. The
table records 20,000 branches under a policy that protects `refs/heads/main`,
split into signed entries of at most the given size, and then verifies `main`
from the start of the RSL in a process with nothing cached.

| Updates per entry | Entries | Write | Verify `main` | Allocated | RSL size |
| ----------------: | ------: | ----: | ------------: | --------: | -------: |
| 1 (reference entries) | 20,000 | 332 s | 100 s | 1.6 GB | 16.4 MB |
| 64 | 313 | 5.0 s | 1.2 s | 45 MB | 252 kB |
| 256 | 79 | 1.3 s | 0.37 s | 27 MB | 106 kB |
| 1,024 | 20 | 0.35 s | 0.16 s | 23 MB | 68 kB |
| 4,096 | 5 | 0.11 s | 0.10 s | 27 MB | 56 kB |
| 20,000 | 1 | 0.04 s | 0.13 s | 52 MB | 52 kB |

![Time to write and to verify a first push of 20,000 references, by maximum
updates per entry](initial-push.svg)

Almost all of the gain comes from leaving one entry per reference behind.
Between the proposed cap of 4,096 and no cap at all the difference is under a
tenth of a second of writing and 4 kB, and verification is no faster. What the
cap does change is the number of signatures: five in place of one. With an
in-process key that is invisible. With a hardware token that needs a touch, or
a signer that needs an interactive login, it is five interactions. A cap of
1,024 would make it 20.

Two costs in the same push do not depend on the cap and are larger than
everything in the table except its first row. The prototype resolves each
reference with its own Git subprocess, about 16 seconds for 20,000 references,
and checks each reference for a duplicate entry with its own RSL lookup, about
53 seconds. Both figures are extrapolated from a sample of 1,000 references. A
bulk entry removes the per-reference cost of signing and storing and leaves
these in place.

A second push that moves all 20,000 references repeats the duplicate check
against a log that now contains them. Extrapolated from the same sample, that
check took about 30 seconds for caps of 256 and above, 54 seconds at 64, and
about 38 minutes with one entry per reference, where each lookup walks
thousands of entries.

**Costs to be aware of.**

* Recording many references does one reference resolution and one RSL lookup
  per reference in the prototype, which costs more than writing the entries.
  A writer SHOULD resolve the references in one operation and find the latest
  entry for all of them in one walk of the RSL.
* A walker looking for one reference in a bulk entry still parses every line.
  Implementations SHOULD scan for the reference they need and avoid
  materializing every update when only one is wanted.
* An entry's message can be far larger than any existing entry's. A writer
  MUST NOT pass it to another process as a command line argument. The
  prototype passes it to `git commit-tree -m`, which fails on Linux once the
  message exceeds 128 KiB. That is about 1,770 updates with 31 byte reference
  names and about 440 with 255 byte names, both well below the cap.
  Other platforms have lower limits. The message has to be supplied on
  standard input or written to the object store directly.
* The entry's signature is relevant to every update. An implementation that
  verifies several references in one process SHOULD verify the signature once
  per entry and reuse the cryptographic result, while still evaluating
  authorization per reference.
* Reconciliation treats a local bulk entry as touching all of its references,
  so it conflicts with remote activity on any of them. A larger entry is more
  likely to need manual resolution after a diverged push.

**Failure behavior.**

* *Recording is all or nothing.* One commit records every update, so there is
  no intermediate state in which the RSL describes part of a multi-reference
  push.
* *A push can still partly fail.* If the remote accepts the RSL and rejects
  some of the pushed references, a bulk entry over-claims for those
  references. The same is true today of the individual entries written before
  a push. The remedy is a qualified skip annotation for the references that
  did not move. Transports SHOULD use an atomic push when they record a bulk
  entry, so that the remote applies all of the updates or none.
* *Concurrent writers.* An entry's number is derived from the tip the writer
  observed. A writer MUST create the entry with that tip as its parent and
  update the RSL reference only if it still points at that tip, otherwise two
  writers can produce an entry whose number does not follow its parent's, which
  readers reject. This hazard predates bulk entries. It matters more here
  because a bulk entry cannot fall back to the unnumbered form.
* *Unknown entry types.* A walker MUST fail when it meets an entry type it
  does not handle, and MUST NOT skip it. This applies to every loop that
  switches on entry type, not only to the parser.

## Backwards Compatibility

This GAP is **not** backwards compatible for readers. A client that does not
implement bulk entries cannot verify an RSL that contains one.

It fails closed. The prototype's compatibility suite builds gittuf v0.8.1,
v0.14.1, and v0.16.0 and confirms that each rejects a log containing a bulk
entry and does not misread it. The parser on the current development branch
likewise rejects any header it does not recognize, so later releases built from
it behave as v0.9.0 through v0.16.0 do. Releases after v0.16.0 SHOULD be added
to the suite before this GAP is marked implemented.

The consequence is a one-way door. The RSL is append only, so once a bulk entry
is recorded in a repository, every client that verifies that repository has to
be upgraded, and there is no way to take the entry back. A single contributor
with a newer client can trigger this for everyone by pushing two references at
once.

To keep that from happening by accident, the rollout is staged:

1. A release adds read support: parsing, verification, display, recovery, and
   reconciliation of bulk entries and annotation qualifiers. The library API
   for writing them is available to applications that opt in. gittuf's own
   transport and commands keep writing one entry per reference.
1. A later release makes gittuf's transport write bulk entries by default,
   after clients have had a release cycle to pick up read support.

Since v0.18.0, clients report an unrecognized entry type with a dedicated error
that identifies the entry and its header, instead of a generic invalid entry
error. The prototype adds a request to upgrade to that message. Releases before
v0.18.0 report only that the entry is invalid.

Everything else is compatible:

* Existing entry types are unchanged, byte for byte. A log without bulk entries
  and without qualified annotations is read identically by old and new clients.
* A plain reference entry is still written for a single update, so repositories
  that never push several references at once never see the new type.
* Annotation qualifiers are additive lines that old clients parse and ignore.
  For a log with no bulk entries, old and new clients reach the same skip
  decisions, as specified under [Annotation Qualifiers](#annotation-qualifiers).
* Policy metadata schemas are not modified.

A repository-level switch in the root of trust that declares whether bulk
entries are permitted was considered. It would make the transition an explicit,
signed decision by the repository's owners and would let verifiers reject a bulk
entry recorded before it was enabled. It is not proposed here because it adds a
policy schema change to a GAP that otherwise needs none, and because gittuf has
no general mechanism yet for declaring the feature level a repository requires.
If such a mechanism is added, bulk entries are a natural first user.

## Security

### What does not change

* **Authorization.** Every update is verified against the rules for its own
  reference, with the same thresholds, attestations, file rules, and global
  rules. Bulk entries introduce no way to authorize an update that a reference
  entry could not.
* **The hash chain.** A bulk entry is one commit with one parent. Ordering,
  numbering, and tamper evidence of the RSL are as before.
* **Policy and attestations lookup.** gittuf references cannot be in a bulk
  entry, so the mechanism that determines which policy applies to an entry is
  untouched.
* **Signature coverage.** The signature covers the whole commit, so no update
  can be added to, removed from, or altered in a signed entry.

### Bypass considerations

**Authorization confusion across references.** The risk specific to this
design is treating "this entry was verified" as a fact about the entry. It is a
fact about one update. An implementation that caches or short-circuits on entry
ID alone would let an update to a protected reference ride on the verification
of a sibling update to an unprotected one, signed by someone authorized only
for the latter. Verification state MUST be keyed by (entry ID, reference name),
and the per-reference authorization check MUST run for every update that is
relied upon.

**Unverified siblings.** Verifying `X` says nothing about the other updates in
the same entry. A consumer that verifies one reference and then acts on another
has verified nothing about the second. This is already true across separate
entries, and is easier to overlook when both are in one object.

**Smuggling through the format.** The parser accepts exactly one shape and
rejects everything else, including duplicate references, gittuf references,
unknown keys, a missing or zero number, and stray blank lines. Reference names
are restricted to a single line without control characters, so a name cannot
inject another line into the entry or mislead a person reading
`gittuf rsl log`. A line containing a second colon fails target ID parsing and
is rejected.

**Old client misread.** Covered under Backwards Compatibility. The format is
constructed so that every released client fails on it. This property depends on
the blank line before the number and MUST be preserved by any future revision of
the format.

**Downgrade.** An attacker cannot make a new client read a bulk entry as a
plain one or the reverse, as the header is inside the signed message. An
attacker who can write to the RSL can re-record updates as individual entries,
which is the pre-existing model and grants nothing.

### Annotations

Skip annotations decide which updates verification considers. Qualifiers narrow
an annotation and never widen it, and skips stay monotonic, so a qualifier
cannot be used to bring a revoked update back into force.

An unqualified skip of a bulk entry revokes every update in it. This is the
intended way to revoke a whole push, and it is also the largest effect one
annotation can have. In the current implementation, verification applies skip
annotations without evaluating who signed them against the policy for the
affected references, so this effect is available to anyone who can append to
the RSL. Bulk entries do not create that gap but they do increase what one
annotation can reach, which the cap on updates bounds. If annotation
authorization is specified in future, a qualified annotation should require
authorization for the references it names, and an unqualified one for every
reference in the entry.

A wrongly applied skip is a denial of service and not an authorization bypass:
verification falls back to the previous unskipped state for the reference and
fails if the reference does not match it.

### Denial of service

* The update cap and the existing custom field limits bound the memory a reader
  needs for one entry.
* A malformed bulk entry makes the RSL unreadable from that point, as any
  malformed entry does today. Strict parsing makes this easier to trigger by
  mistake from a third party writer. Writers MUST validate with the same rules
  as the parser before signing, and a synchronization point that validates
  pushes SHOULD reject an RSL update containing an entry it cannot parse.
* An actor permitted to append to the RSL can force every older client to fail
  by recording one bulk entry. This is a consequence of failing closed, and is
  the reason for the staged rollout.

### Signing more with one signature

One signature now attests to several updates. For a person, this is the same
set of updates their push contained, recorded automatically by the transport,
so it does not ask them to vouch for more than before. For a service that signs
on behalf of others, a compromised or confused signing step covers up to 4,096
references in one operation where it previously covered one. The per-reference
authorization check on the verifying side is unchanged, so such an entry is
still only as valid as the signer's authorization for each reference.

### Implementation footguns

* Keying anything by entry ID alone. Audit every map, cache, and index.
* A type switch over entry types without a failing default. A walker that
  silently skips a bulk entry hides its updates from verification.
* Expanding a bulk entry in one walker and not another. All walkers should go
  through one expansion helper so their view of the log is the same.
* Committing an expanded update as if it were an entry. Expanded updates are
  read-only views and must be refused by the write path.
* Filtering annotations by entry ID and forgetting the qualifier. Helpers that
  return "annotations for this entry" return a per-entry list, which callers
  must narrow per reference.
* Assigning the entry number from one read of the RSL tip and committing
  against another.

## Prototype Implementation

A prototype is available in
[gittuf/gittuf#1583](https://github.com/gittuf/gittuf/pull/1583). It implements
the entry type, annotation qualifiers, per-reference expansion in every RSL
walker, verification, recovery, reconciliation, display, tip-pinned commits,
and a compatibility suite against older releases.

The prototype predates this document and differs from it in the following
ways. Each is a change this GAP asks of the implementation.

* The parser accepts a bulk entry with `number: 0`. This GAP requires a number
  greater than zero.
* A qualifier on a plain reference entry is honored, so a qualifier naming a
  different reference leaves the entry unskipped. This GAP requires the
  qualifier to be ignored, to agree with older clients.
* There is no cap on updates per entry or qualifiers per entry ID.
* The entry message is passed to Git as a command line argument, so writing
  an entry with a message over 128 KiB fails on Linux. See
  [Performance and Resilience](#performance-and-resilience).
* Reference names are checked for the `refs/` prefix, the gittuf namespace,
  and surrounding whitespace, and not for embedded spaces or control
  characters.
* The transport writes bulk entries as soon as the client supports them. This
  GAP stages that behind a release with read support.
* The mixed push ordering for gittuf references is not implemented, as the
  transport does not create entries for `refs/gittuf/*` during a push.
* The multi-reference recording API does not pass custom fields or the
  reference name override option through.

## Changelog

## References

* [gittuf Design Document](/docs/design-document.md)
* [GAP-2: gittuf on the Forge](/docs/gaps/2/README.md)
* [GAP-7: Application-Defined Custom Fields](/docs/gaps/7/README.md)
* [gittuf/gittuf#1583: rsl: add bulk reference entries](https://github.com/gittuf/gittuf/pull/1583)
* [gittuf/gittuf#1581: rsl: report unknown entry types with upgrade guidance](https://github.com/gittuf/gittuf/pull/1581)
