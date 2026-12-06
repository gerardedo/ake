# Formal analysis

The analysis of `ake-pq-v1` is in four directories. Each states its own
scope, what it assumes and how to reproduce its results.

- Computational argument: [computational/](computational/README.md)
- Mechanized computational games: [cryptoverif/](cryptoverif/README.md),
  recorded in [cryptoverif/RESULTS.md](cryptoverif/RESULTS.md)
- Symbolic models: [proverif/](proverif/README.md), recorded in
  [proverif/RESULTS.md](proverif/RESULTS.md)
- Bounded temporal models: [temporal/](temporal/README.md), recorded in
  [temporal/RESULTS.md](temporal/RESULTS.md)
- Overall assurance map: [ANALYSIS.md](../ANALYSIS.md)

The computational argument treats the exchange of an in-band rekey by hand: its
rekey input, the origin of its two messages and the cases of a party that holds
a Channel's state. Four of the games check selected steps of that argument,
under the interfaces their README names: the rekey input at both endpoints of an
exchange on each of its two routes, with a perfectly correct ML-KEM and an
injective transcript hash, and on the X25519 route with a Gap-DH interface for a
group of prime order and curve inputs only; the admission key and the channel
instance identifier; and the origin of the two messages.

One symbolic model, [proverif/inband.pv](proverif/inband.pv), contains that
exchange in its ideal setting, with a Channel's root taken as a fresh value that
its endpoints hold. It states as structural checks and controls: secrecy of the
next epoch without the Channel's state; secrecy, message origin and activation
against a holder of the active state that has neither identity key and no use of
a signer; what a disclosed candidate that the endpoints follow exposes; the
signer residual; and, given a replacement, secrecy on a channel that replaces
one, with no handshake: the identity check and the seek after rekeys that abort
ask for such a channel, and the model has it only once it exists.

A bounded temporal model follows the in-band exchange on an established
Channel. It checks activation, work limits, Driver escalation and local Link
scheduling, including identity checks and key age. Progress depends on the
timer, retirement and delivery premises of the selected configuration. The
model abstracts authenticated bytes and leaves cryptography, the two-Link
replacement handshake and refinement from Go outside its scope. The assurance
map's section on in-band rekeys names what is outstanding.
