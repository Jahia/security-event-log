#!/bin/sh
# A sound device that throws the sound away, and a speech service that uses it.
printf 'pcm.!default { type null }\nctl.!default { type null }\n' > "$HOME/.asoundrc"
mkdir -p "$HOME/.config/speech-dispatcher"
cp /etc/speech-dispatcher/speechd.conf "$HOME/.config/speech-dispatcher/speechd.conf"
printf '\nAudioOutputMethod "alsa"\n' >> "$HOME/.config/speech-dispatcher/speechd.conf"
