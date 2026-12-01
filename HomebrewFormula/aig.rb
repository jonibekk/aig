class Aig < Formula
  desc "Masks secrets and personal data before they reach AI tools"
  homepage "https://github.com/jonibekk/aig"
  license "AGPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.3/aig-macos-arm64"
      sha256 "e079972334c21671afdf4ba2585fce1a29aa1f4b3221790f5426674b03349d58"
    end
    on_intel do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.3/aig-macos-x86_64"
      sha256 "17c902997ad4068aba3a8deac35a156a777a9223d85c7f01ae1e9754cbce432f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.3/aig-linux-arm64"
      sha256 "7e45bd0c1eac60f50a53c3fe0bf2143ec81fb949b94e563a62fff227234ce8b2"
    end
    on_intel do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.3/aig-linux-x86_64"
      sha256 "d6fdd18b2ebe079a2caa9a6519fc937b169bbbcfbdc22c6880deb2a98c88e42c"
    end
  end

  # Install the downloaded binary as the aig command
  def install
    bin.install Dir["aig-*"].first => "aig"
  end

  # Tell the user to run aig install after
  def caveats
    <<~EOS
      Run this once to set up the certificate, proxy routing and background service:
        aig install

      After `brew upgrade aig`, run `aig install` again to restart the service
      on the new version. Your certificate is kept, so there is no new prompt.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/aig --version")
  end
end
