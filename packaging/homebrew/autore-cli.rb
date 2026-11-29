class AutoreCli < Formula
  desc "Bounded static reverse engineering for analysts and AI agents"
  homepage "https://github.com/timwhitez/AutoRE-CLI"
  version "0.1.15"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-macos-arm64.tar.gz"
      sha256 "7ec93d132a65683476c66c118c24c3cc0b162cfe79923150cf729b12bde1e163"
    else
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-macos-x86_64.tar.gz"
      sha256 "dda8a5256af0fe0db6e6d6733e5396ee7558f3571420c32d666fc5250e48ea6d"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-linux-arm64.tar.gz"
      sha256 "88179045a71fb0d803807033ec630fe21eae0fbf2bc6a263f31cc898e2969ece"
    elsif Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-linux-x86_64.tar.gz"
      sha256 "1f9f218dab8bf4f23c9ff445ecb2335229ef4257f8123ec6386b4a210884bc31"
    else
      odie "AutoRE-CLI has no release for this Linux architecture"
    end
  end

  def install
    binary = if OS.mac?
      Hardware::CPU.arm? ? "bin/macos-arm64/auto-re-cli" : "bin/macos-x86_64/auto-re-cli"
    elsif Hardware::CPU.arm?
      "bin/linux-arm64/auto-re-cli"
    else
      "bin/linux-x86_64/auto-re-cli"
    end
    bin.install binary => "auto-re-cli"
  end

  test do
    assert_equal "auto-re-cli #{version}", shell_output("#{bin}/auto-re-cli --version").strip
  end
end
