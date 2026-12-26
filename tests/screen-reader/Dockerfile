# A real screen reader on a virtual display: Orca reads Chromium, and writes what it says to a file.
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
        xvfb openbox dbus-x11 at-spi2-core orca speech-dispatcher espeak-ng chromium xdotool \
        python3 python3-websocket imagemagick procps fonts-dejavu-core x11-utils \
    && useradd -m tester
USER tester
WORKDIR /home/tester
