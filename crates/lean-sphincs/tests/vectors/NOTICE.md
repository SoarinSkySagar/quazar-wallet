`known-answers.json` is extracted from `formal/Tests/Spec.lean` of github.com/ethereum/lean-sphincs
(commit f3b25a4; `Scheme/Spec.lean` is identical at 164608f), MIT OR Apache-2.0. It holds the
standard profile's known answer (seed `80 81 .. 9f`, message `a0 a1 .. c3`: public key, full
5,646-byte signature, the key-generation intermediates and the randomizer), and signatures that
exercise the highest top leaf, a digit sum of 341, and a flipped root bit.
