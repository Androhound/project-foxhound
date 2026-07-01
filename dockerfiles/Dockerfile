FROM ubuntu:22.04 AS foxhound-android-dev

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    wget python3 python3-pip python3-distutils \
    autoconf2.13 ccache libnspr4-dev git \
    openjdk-17-jdk nodejs npm curl unzip

WORKDIR /usr/local/src/foxhound-build

RUN GIT_SSL_NO_VERIFY=true git clone --depth=1 https://github.com/SAP/project-foxhound -b main .

RUN ./mach --no-interactive bootstrap --application-choice="GeckoView/Firefox for Android"

RUN echo 'ac_add_options --target=aarch64-linux-android' > mozconfig && \
    echo 'ac_add_options --enable-project=mobile/android' >> mozconfig && \
    echo 'ac_add_options --enable-release' >> mozconfig

RUN ./mach build

RUN ./mach gradle fenix:assembleDebug
