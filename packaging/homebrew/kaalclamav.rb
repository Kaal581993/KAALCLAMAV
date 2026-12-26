class Kaalclamav < Formula
  desc "Lightweight C17 antivirus, kernel monitor, SSD TBW meter, and agentic threat suite"
  homepage "https://kaal581993.github.io/KAALCLAMAV/"
  url "https://github.com/Kaal581993/KAALCLAMAV/archive/refs/tags/v0.2.0.tar.gz"
  sha256 "53096201f2a8443df2e03e8ab14057218be115f43e9125dded62d4e10b288457"
  license "GPL-2.0-or-later"

  depends_on "cmake" => :build
  depends_on "pkg-config" => :build
  depends_on "clamav"
  depends_on "curl"
  depends_on "openssl@3"
  depends_on "yara"
  depends_on "qt"

  def install
    system "cmake", "-S", ".", "-B", "build",
           "-DCMAKE_PREFIX_PATH=#{Formula["qt"].opt_prefix}",
           *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    assert_match "KAALCLAMAV", shell_output("#{bin}/kaalclamav --version")
    system "#{bin}/kaalclamav", "--self-test"
  end
end
