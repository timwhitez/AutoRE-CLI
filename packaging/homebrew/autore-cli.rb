class AutoreCli < Formula
  desc "Bounded static reverse engineering for analysts and AI agents"
  homepage "https://github.com/timwhitez/AutoRE-CLI"
  version "0.1.15"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-macos-arm64.tar.gz"
      sha256 "df814d1ec3f639f5e34aaad67e719cf25232a2ef6cdf1e6296d87618193e803b"
    else
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-macos-x86_64.tar.gz"
      sha256 "971f0915b40952a0e73feb4e7713f4d1225ecb303e89237124f3535d73caec26"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-linux-arm64.tar.gz"
      sha256 "4909169b789a65da42a3f357ea21306b34c47f6993c47499b1dca3f879a7f39d"
    elsif Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.15/AutoRE-CLI-0.1.15-linux-x86_64.tar.gz"
      sha256 "24fd7c0abcac2531cd542e9a2bf7e3df5bf1d443d5793201f2d5c780281f9d9d"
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
