class AutoreCli < Formula
  desc "Bounded static reverse engineering for analysts and AI agents"
  homepage "https://github.com/timwhitez/AutoRE-CLI"
  version "0.1.15"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-macos-arm64.tar.gz"
      sha256 "fcd118cf5dda2ccfd5589ae98debfade7588565bf8b1da96686f18be5fbe336e"
    else
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-macos-x86_64.tar.gz"
      sha256 "988b4f5122427950ab75f8a4bfc86e242e0de121432fb1bc649728298f526c3e"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-linux-arm64.tar.gz"
      sha256 "efc4d798f6af892d92cac7c344b0214760ebbadb49af5dbd63c8fd5a4ce0b551"
    elsif Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-linux-x86_64.tar.gz"
      sha256 "b05e3fb46053f6995c5e1a5d435794125466e30308e977888ec406b9b8678524"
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
