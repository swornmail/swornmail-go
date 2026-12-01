# Changelog

There are no tagged releases yet. The `-01` wire format is frozen.

## Unreleased

Record *acceptance* was tightened within `-01`: a policy `u=` coarser than
any prefix in the same record, a `rua=` outside a conservative ASCII
`mailto:<dot-atom>@<domain>`, and any octet outside printable US-ASCII in a
record are now malformed. Token bytes are unchanged and every pre-existing
vector still passes byte-identically. `sworn genrecord` never emitted any of
those shapes; an operator who hand-wrote one must fix the record.
