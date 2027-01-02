# aros-audio

Sound output and recording for the selected AROS ABI profile, on top of `ahi.device`. An
`Output` plays samples that the program computes or reads, without gaps
between the buffers and next to the sound of other programs. `Output::play`
waits for room, and `Output::write` never waits, for programs with a window.
An `Input` records from the microphone or line input in the background.

The crate is `no_std` and is the same on ABI-v1 and ABI-v11.
