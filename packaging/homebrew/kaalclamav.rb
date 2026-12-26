class Kaalclamav < Formula
  desc "Lightweight C17 antivirus, kernel monitor, SSD TBW meter, and agentic threat suite"
  homepage "https://kaal581993.github.io/KAALCLAMAV/"
  url "https://github.com/Kaal581993/KAALCLAMAV/archive/refs/tags/v0.2.0.tar.gz"
  sha256 "df1de381a7a0353160152e3fd042a32167c54ac4662ce1a0e1e7a9b0785ef7cd"
  license "GPL-2.0-or-later"

  depends_on "cmake" => :build
  depends_on "pkg-config" => :build
  depends_on "clamav"
  depends_on "curl"
  depends_on "openssl@3"
  depends_on "yara"

  def install
    system "cmake", "-S", ".", "-B", "build",
           "-DKAAL_ENABLE_UI=OFF",
           *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    assert_match "KAALCLAMAV", shell_output("#{bin}/kaalclamav --version")
    system "#{bin}/kaalclamav", "--self-test"
  end
end
