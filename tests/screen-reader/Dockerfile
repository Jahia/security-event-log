# A real screen reader on a virtual display: Orca reads Chromium, and writes what it says to a file.
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
        xvfb openbox dbus-x11 at-spi2-core orca speech-dispatcher espeak-ng chromium xdotool \
        python3 imagemagick procps fonts-dejavu-core x11-utils \
    && useradd -m tester
# Orca keeps its debug file in a buffer, so a phrase can reach the file long after Orca spoke it. The
# scenario reads the file at each key: Orca must write each line at once. The build fails when the
# line of Orca changes.
RUN sed -i "s/open(args.debug_file, 'w')/open(args.debug_file, 'w', buffering=1)/" /usr/bin/orca \
    && grep -q 'buffering=1' /usr/bin/orca
USER tester
WORKDIR /home/tester
