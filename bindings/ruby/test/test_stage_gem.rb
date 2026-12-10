# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require_relative "../scripts/stage_gem"

# The generated standalone crate of the gem (Contract 02 "Source distributions build outside
# the repo"): the release profile of the workspace and the exact core crate.
class TestStageGem < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  REPO = File.expand_path("../..", ROOT)

  def metadata
    GemStage.cargo_metadata(File.join(ROOT, GemStage::EXT, "Cargo.toml"), "--no-deps")
  end

  def with_env(vars)
    saved = vars.keys.to_h { |name| [name, ENV.fetch(name, nil)] }
    vars.each { |name, value| ENV[name] = value }
    yield
  ensure
    saved.each { |name, value| ENV[name] = value }
  end

  def test_the_workspace_release_profile_is_carried_into_the_manifest
    profile = GemStage.release_profile(REPO)
    assert_includes profile, 'lto = "thin"'
    assert_includes profile, "codegen-units = 1"
    assert_includes profile, "opt-level = 3"
    refute_includes profile, "[workspace", "only the profile table is copied"
    manifest = GemStage.manifest(metadata, profile)
    assert_includes manifest, "[profile.release]\nopt-level = 3\nlto = \"thin\"\ncodegen-units = 1"
    assert_includes manifest, "[workspace]"
    refute_includes manifest, "workspace = true"
  end

  def test_a_workspace_without_a_release_profile_is_refused
    Dir.mktmpdir do |repo|
      File.write(File.join(repo, "Cargo.toml"), "[workspace]\nmembers = []\n")
      err = assert_raises(RuntimeError) { GemStage.release_profile(repo) }
      assert_match(/no \[profile\.release\]/, err.message)
    end
  end

  # `cargo package` of a sibling crate (the CLI) leaves `xwing-hpke-cli-*.crate` next to the core's;
  # a newer sibling must never be vendored in its place.
  def test_the_core_crate_is_picked_by_its_exact_name
    # A private target directory: the repo's own `target/` is never read, written or deleted.
    Dir.mktmpdir("pqe-stage-target") do |target|
      with_env("CARGO_TARGET_DIR" => target) do
        meta = metadata
        assert_equal File.realpath(target), File.realpath(meta.fetch("target_directory"))
        version = meta["packages"].find { |p| p["name"] == "xwing-hpke" }.fetch("version")
        decoy = File.join(target, "package", "xwing-hpke-cli-#{version}.crate")
        FileUtils.mkdir_p(File.dirname(decoy))
        File.write(decoy, "not a crate")
        File.utime(Time.now + 3600, Time.now + 3600, decoy)
        Dir.mktmpdir("pqe-stage") do |stage|
          GemStage.vendor_core!(REPO, stage, meta)
          manifest = File.read(File.join(stage, "vendor", "xwing-hpke", "Cargo.toml"))
          assert_match(/^name = "xwing-hpke"$/, manifest)
          assert_match(/^version = "#{Regexp.escape(version)}"$/, manifest)
        end
        assert_path_exists decoy, "the sibling crate is left alone"
      end
    end
  end

  def test_the_core_must_be_in_the_workspace
    err = assert_raises(RuntimeError) { GemStage.vendor_core!(REPO, "unused", { "packages" => [] }) }
    assert_match(/not in the workspace/, err.message)
  end

  def test_a_missing_crate_is_an_error
    Dir.mktmpdir do |target|
      fake = { "packages" => [{ "name" => "xwing-hpke", "version" => "0.0.0-none" }], "target_directory" => target }
      err = assert_raises(RuntimeError) { GemStage.vendor_core!(REPO, "unused", fake) }
      assert_match(/produced no xwing-hpke-0\.0\.0-none\.crate/, err.message)
    end
  end
end
