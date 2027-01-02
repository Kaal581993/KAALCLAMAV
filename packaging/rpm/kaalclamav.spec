Name:           kaalclamav
Version:        2.2.1
Release:        1%{?dist}
Summary:        Cross-platform C17 antivirus, kernel/eBPF monitor, and agentic threat suite
License:        GPL-2.0-or-later
URL:            https://github.com/Kaal581993/KAAL_SHANI_Security_Agent
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz

BuildRequires:  cmake ninja-build gcc gcc-c++ clang pkgconfig
BuildRequires:  clamav-devel openssl-devel libcurl-devel systemd-devel
BuildRequires:  libinput-devel libbpf-devel yara-devel qt6-qtbase-devel
Requires:       clamav openssl-libs libcurl qt6-qtbase

%description
KAALCLAMAV is a lightweight C17 security suite combining ClamAV, YARA,
eBPF/fanotify kernel monitoring, AI agentic harness & spyware detection,
installed package integrity scanning, and SSD TBW consumption telemetry.

%prep
%autosetup -n KAAL_SHANI_Security_Agent-%{version}

%build
%cmake -S native -G Ninja
%cmake_build

%install
%cmake_install

%check
%ctest

%files
%license COPYING LICENSE.md
%doc README.md
%{_bindir}/kaal-security-agent
%{_bindir}/kaal
%{_bindir}/kaal-updater
%{_bindir}/kaal-security-agent-ui
%{_datadir}/kaalclamav/rules/
%{_datadir}/applications/kaal-security-agent.desktop
%{_datadir}/icons/hicolor/256x256/apps/kaal-security-agent.png
