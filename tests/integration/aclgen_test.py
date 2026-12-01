# Copyright 2015 The Capirca Project Authors All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import hashlib
import multiprocessing
import os
import pathlib
import shutil
import sys
import tempfile
from unittest import mock

from absl import app
from absl import flags
from absl.testing import absltest
from capirca import aclgen
from capirca.utils import inputmanifest

FLAGS = flags.FLAGS
aclgen.SetupFlags()  # Ensure flags are set up only once
# Pass only the program name into absl so it uses the default flags
FLAGS(sys.argv[0:1])


class TestAclGenDemo(absltest.TestCase):
  """Ensure Capirca demo runs successfully out-of-the-box."""

  def setUp(self):
    super().setUp()
    self.test_subdirectory = tempfile.mkdtemp()
    self.def_dir = os.path.join(self.test_subdirectory, 'def')
    self.pol_dir = os.path.join(self.test_subdirectory, 'policies')
    shutil.rmtree(self.test_subdirectory, ignore_errors=True)
    os.mkdir(self.test_subdirectory)
    shutil.copytree('def', self.def_dir)
    shutil.copytree('policies', self.pol_dir)
    self.context = multiprocessing.get_context()
    self.max_renderers = 10
    self.exp_info = 2
    self.ignore_directories = ['DEPRECATED', 'def']

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_smoke_test_generates_successfully(self, mock_writer):
    aclgen.Run(
        self.pol_dir,
        self.def_dir,
        None,
        self.test_subdirectory,
        self.exp_info,
        self.max_renderers,
        self.ignore_directories,
        None,
        None,
        self.context,
    )
    files = [
        'sample_cisco_lab.acl',
        'sample_cloudarmor.gca',
        'sample_gce.gce',
        'sample_ipset.ips',
        'sample_juniper_loopback.jcl',
        'sample_juniperevo_loopback.evojcl',
        'sample_multitarget.acl',
        'sample_multitarget.asa',
        'sample_multitarget.bacl',
        'sample_multitarget.eacl',
        'sample_multitarget.ipt',
        'sample_multitarget.jcl',
        'sample_multitarget.evojcl',
        'sample_multitarget.msmpc',
        'sample_multitarget.xacl',
        'sample_multitarget.nxacl',
        'sample_nsxv.nsx',
        'sample_nsxt.nsxt',
        'sample_packetfilter.pf',
        'sample_speedway.ipt',
        'sample_srx.srx',
        'sample_paloalto.xml',
        'sample_nftables-mixed-icmp.nft',
        'sample_nftables-mixed-multiple-headers-combo.nft',
        'sample_nftables.nft',
        'sample_nftables-dev.nft',
        'sample_stateful_multitarget_simple.xml',
        'sample_stateful_multitarget_simple.srx',
        'sample_stateful_multitarget_complex.xml',
        'sample_stateful_multitarget_complex.srx',
        'sample_k8s.yml',
    ]
    expected = [
        mock.call(pathlib.Path(self.test_subdirectory, f), mock.ANY)
        for f in files
    ]
    mock_writer.assert_has_calls(expected, any_order=True)

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_generate_single_policy(self, mock_writer):
    policy_file = os.path.join(self.test_subdirectory,
                               'policies/pol/sample_cisco_lab.pol')
    aclgen.Run(
        self.pol_dir,
        self.def_dir,
        policy_file,
        self.test_subdirectory,
        self.exp_info,
        self.max_renderers,
        self.ignore_directories,
        None,
        None,
        self.context,
    )
    mock_writer.assert_called_with(
        pathlib.Path(self.test_subdirectory, 'sample_cisco_lab.acl'), mock.ANY)

  # Test to ensure existence of the entry point function for installed script.
  @mock.patch.object(aclgen, 'SetupFlags', autospec=True)
  @mock.patch.object(app, 'run', autospec=True)
  def test_entry_point(self, mock_run, mock_flags):
    aclgen.EntryPoint()
    mock_flags.assert_called_with()
    mock_run.assert_called_with(aclgen.main)


class TestInputManifest(absltest.TestCase):
  """End to end behavior of --write_input_manifest/--check_input_manifest."""

  def setUp(self):
    super().setUp()
    self.test_subdirectory = tempfile.mkdtemp()
    self.def_dir = os.path.join(self.test_subdirectory, 'def')
    self.pol_dir = os.path.join(self.test_subdirectory, 'policies')
    self.out_dir = os.path.join(self.test_subdirectory, 'out')
    shutil.rmtree(self.test_subdirectory, ignore_errors=True)
    os.mkdir(self.test_subdirectory)
    shutil.copytree('def', self.def_dir)
    shutil.copytree('policies', self.pol_dir)
    os.mkdir(self.out_dir)
    self.context = multiprocessing.get_context()
    self.exp_info = 2
    self.ignore_directories = ['DEPRECATED', 'def']
    self.manifest_path = os.path.join(self.test_subdirectory,
                                      'input-manifest.json')

  def _Run(self, write=None, check=None, policy_file=None,
           max_renderers=1):
    aclgen.Run(
        self.pol_dir,
        self.def_dir,
        policy_file,
        self.out_dir,
        self.exp_info,
        max_renderers,
        self.ignore_directories,
        None,
        None,
        self.context,
        write_input_manifest=write,
        check_input_manifest=check,
    )

  def _LoadManifest(self):
    return inputmanifest.LoadManifest(self.manifest_path)

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_write_manifest_records_every_input_with_real_digests(
      self, mock_writer
  ):
    self._Run(write=self.manifest_path)

    manifest = self._LoadManifest()
    # The manifest really landed on disk, next to (not inside) the ACL output.
    self.assertTrue(os.path.exists(self.manifest_path))
    self.assertNotIn('input-manifest.json', os.listdir(self.out_dir))

    self.assertEqual(manifest['policies'], sorted(manifest['policies']))
    keys = [(f['root'], f['path']) for f in manifest['files']]
    self.assertEqual(keys, sorted(keys))
    self.assertEqual(len(keys), len(set(keys)))

    # Every selected policy entry is also a file record.
    for policy in manifest['policies']:
      self.assertIn(('policy', policy), keys)
    # The shared include is recorded once even though several policies use it.
    self.assertEqual(
        keys.count(('policy', 'includes/untrusted-networks-blocking.inc')), 1)
    # All naming definition files are records.
    self.assertIn(('definitions', 'NETWORK.net'), keys)
    self.assertIn(('definitions', 'LARGE_NETWORK.net'), keys)
    self.assertIn(('definitions', 'SERVICES.svc'), keys)

    # Each digest is the SHA-256 of the actual raw bytes on disk.
    for record in manifest['files']:
      base = ('policies' if record['root'] == 'policy' else 'def')
      raw = pathlib.Path(self.test_subdirectory, base,
                         record['path']).read_bytes()
      self.assertEqual(hashlib.sha256(raw).hexdigest(), record['sha256'])

    # Rendered ACLs are still written in write mode.
    self.assertGreater(mock_writer.call_count, 0)

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_check_accepts_identical_inputs(self, mock_writer):
    self._Run(write=self.manifest_path)
    mock_writer.reset_mock()

    self._Run(check=self.manifest_path)
    self.assertGreater(mock_writer.call_count, 0)

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_check_rejects_tampered_include_and_writes_nothing(
      self, mock_writer
  ):
    self._Run(write=self.manifest_path)
    mock_writer.reset_mock()

    include = pathlib.Path(
        self.pol_dir, 'includes/untrusted-networks-blocking.inc')
    with open(include, 'a') as f:
      f.write('\n# tampered after review\n')

    with self.assertRaises(inputmanifest.ManifestError):
      self._Run(check=self.manifest_path)
    mock_writer.assert_not_called()

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_check_rejects_tampered_definition(self, mock_writer):
    self._Run(write=self.manifest_path)
    mock_writer.reset_mock()

    with open(pathlib.Path(self.def_dir, 'NETWORK.net'), 'a') as f:
      f.write('\nUNREVIEWED_NET = 192.0.2.99/32\n')

    with self.assertRaisesRegex(inputmanifest.ManifestError,
                                'definitions/NETWORK.net'):
      self._Run(check=self.manifest_path)
    mock_writer.assert_not_called()

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_check_rejects_added_policy_entry(self, mock_writer):
    self._Run(write=self.manifest_path)
    mock_writer.reset_mock()

    shutil.copyfile(
        pathlib.Path(self.pol_dir, 'pol/sample_cisco_lab.pol'),
        pathlib.Path(self.pol_dir, 'pol/sample_unreviewed.pol'))

    with self.assertRaisesRegex(inputmanifest.ManifestError,
                                'policy entry list'):
      self._Run(check=self.manifest_path)
    mock_writer.assert_not_called()

  def test_write_and_check_flags_are_mutually_exclusive(self):
    with self.assertRaisesRegex(inputmanifest.ManifestError,
                                'mutually exclusive'):
      self._Run(write=self.manifest_path, check=self.manifest_path)
    self.assertFalse(os.path.exists(self.manifest_path))

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_render_failure_writes_no_acl_or_manifest(self, mock_writer):
    with open(pathlib.Path(self.pol_dir, 'pol/broken.pol'), 'w') as f:
      f.write('header {\n  target:: cisco broken\n}\n'
              'term t {\n  not-a-valid-keyword:: x\n}\n')

    with self.assertRaises(inputmanifest.ManifestError):
      self._Run(write=self.manifest_path)
    self.assertFalse(os.path.exists(self.manifest_path))
    self.assertEqual(os.listdir(self.out_dir), [])
    mock_writer.assert_not_called()

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_single_policy_render_failure_writes_nothing(self, mock_writer):
    broken = pathlib.Path(self.pol_dir, 'pol/broken.pol')
    with open(broken, 'w') as f:
      f.write('header {\n  target:: cisco broken\n}\n'
              'term t {\n  not-a-valid-keyword:: x\n}\n')

    with self.assertRaises(inputmanifest.ManifestError):
      self._Run(write=self.manifest_path, policy_file=str(broken))
    self.assertFalse(os.path.exists(self.manifest_path))
    self.assertEqual(os.listdir(self.out_dir), [])
    mock_writer.assert_not_called()

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_single_policy_manifest(self, mock_writer):
    policy_file = pathlib.Path(
        self.pol_dir, 'pol/sample_multitarget.pol')
    self._Run(write=self.manifest_path, policy_file=str(policy_file))

    manifest = self._LoadManifest()
    self.assertEqual(manifest['policies'], ['pol/sample_multitarget.pol'])
    keys = [(f['root'], f['path']) for f in manifest['files']]
    self.assertIn(('policy', 'pol/sample_multitarget.pol'), keys)
    self.assertIn(('policy', 'includes/untrusted-networks-blocking.inc'),
                  keys)

    # The same reviewed manifest gates a deployment run of that one policy.
    self._Run(check=self.manifest_path, policy_file=str(policy_file))

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_single_policy_check_rejects_different_entry(self, mock_writer):
    policy_file = pathlib.Path(self.pol_dir, 'pol/sample_multitarget.pol')
    self._Run(write=self.manifest_path, policy_file=str(policy_file))
    mock_writer.reset_mock()

    other = pathlib.Path(self.pol_dir, 'pol/sample_cisco_lab.pol')
    with self.assertRaises(inputmanifest.ManifestError):
      self._Run(check=self.manifest_path, policy_file=str(other))
    mock_writer.assert_not_called()

  def test_malformed_manifest_rejected(self):
    pathlib.Path(self.manifest_path).write_bytes(b'{not valid json')
    with self.assertRaises(inputmanifest.ManifestError):
      self._Run(check=self.manifest_path)
    self.assertEqual(os.listdir(self.out_dir), [])

  @mock.patch.object(aclgen, '_WriteFile', autospec=True)
  def test_parallel_workers_share_one_snapshot(self, mock_writer):
    self._Run(write=self.manifest_path, max_renderers=4)
    manifest = self._LoadManifest()
    self.assertGreater(len(manifest['policies']), 1)
    # Re-checking the same manifest with the parallel path must succeed.
    self._Run(check=self.manifest_path, max_renderers=4)


def main(unused_argv):
  absltest.main()


if __name__ == '__main__':
  app.run(main)
