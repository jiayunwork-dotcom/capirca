# Copyright 2025 The Capirca Project Authors All Rights Reserved.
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
import json
import os
import pathlib
import tempfile

from absl.testing import absltest
from capirca.utils import inputmanifest

DIGEST_A = hashlib.sha256(b'a').hexdigest()
DIGEST_B = hashlib.sha256(b'b').hexdigest()


def ValidManifest():
  return {
      'policies': ['pol/a.pol', 'pol/b.pol'],
      'files': [
          {'root': 'definitions', 'path': 'NET.net', 'sha256': DIGEST_A},
          {'root': 'policy', 'path': 'includes/x.inc', 'sha256': DIGEST_B},
          {'root': 'policy', 'path': 'pol/a.pol', 'sha256': DIGEST_A},
          {'root': 'policy', 'path': 'pol/b.pol', 'sha256': DIGEST_B},
      ],
  }


class ValidateManifestTest(absltest.TestCase):

  def test_valid_manifest_accepted(self):
    self.assertEqual(
        inputmanifest.ValidateManifest(ValidManifest()), ValidManifest())

  def test_wrong_top_level_shape(self):
    for bad in ([], 'x', 1, None, {}, {'policies': []},
                {'policies': [], 'files': [], 'extra': []}):
      with self.assertRaises(inputmanifest.ManifestError):
        inputmanifest.ValidateManifest(bad)

  def test_policies_must_be_sorted_unique_strings(self):
    manifest = ValidManifest()
    manifest['policies'] = ['pol/b.pol', 'pol/a.pol']
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'sorted'):
      inputmanifest.ValidateManifest(manifest)
    manifest['policies'] = ['pol/a.pol', 'pol/a.pol']
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'duplicate'):
      inputmanifest.ValidateManifest(manifest)
    manifest['policies'] = [1]
    with self.assertRaises(inputmanifest.ManifestError):
      inputmanifest.ValidateManifest(manifest)

  def test_file_records_validated(self):
    bad_records = [
        {'root': 'other', 'path': 'a', 'sha256': DIGEST_A},
        {'root': 'policy', 'path': '/abs/a.pol', 'sha256': DIGEST_A},
        {'root': 'policy', 'path': 'a/../b.pol', 'sha256': DIGEST_A},
        {'root': 'policy', 'path': 'a//b.pol', 'sha256': DIGEST_A},
        {'root': 'policy', 'path': './a.pol', 'sha256': DIGEST_A},
        {'root': 'policy', 'path': 'a.pol', 'sha256': 'UPPER' + '0' * 59},
        {'root': 'policy', 'path': 'a.pol', 'sha256': 'abc'},
        {'root': 'policy', 'path': 'a.pol'},
        {'path': 'a.pol', 'sha256': DIGEST_A},
    ]
    for record in bad_records:
      manifest = ValidManifest()
      manifest['files'] = [record]
      with self.assertRaises(inputmanifest.ManifestError):
        inputmanifest.ValidateManifest(manifest)

  def test_files_must_be_sorted_and_unique(self):
    manifest = ValidManifest()
    manifest['files'] = list(reversed(manifest['files']))
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'sorted'):
      inputmanifest.ValidateManifest(manifest)

    manifest = ValidManifest()
    manifest['files'].append(dict(manifest['files'][0]))
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'duplicate'):
      inputmanifest.ValidateManifest(manifest)

  def test_relative_path_rules(self):
    good = ['a.pol', 'pol/a.pol', 'a-b/c_d.inc', 'a/b/c.pol']
    for path in good:
      self.assertEqual(inputmanifest.ValidateRelativePath(path), path)
    for bad in ['', '.', '..', '/a.pol', 'a/./b', 'a/../b', 'a//b',
                'a\\b.pol', 1, None]:
      with self.assertRaises(inputmanifest.ManifestError):
        inputmanifest.ValidateRelativePath(bad)

  def test_load_manifest_rejects_bad_json_and_encoding(self):
    with tempfile.TemporaryDirectory() as tmp:
      path = pathlib.Path(tmp, 'm.json')
      path.write_bytes(b'{not json')
      with self.assertRaisesRegex(inputmanifest.ManifestError, 'read'):
        inputmanifest.LoadManifest(str(path))
      path.write_bytes(b'\xff\xfe' + json.dumps(ValidManifest()).encode())
      with self.assertRaises(inputmanifest.ManifestError):
        inputmanifest.LoadManifest(str(path))
      with self.assertRaises(inputmanifest.ManifestError):
        inputmanifest.LoadManifest(os.path.join(tmp, 'missing.json'))

  def test_load_manifest_accepts_utf8(self):
    with tempfile.TemporaryDirectory() as tmp:
      path = pathlib.Path(tmp, 'm.json')
      path.write_text(
          json.dumps(ValidManifest(), ensure_ascii=False), encoding='utf-8')
      self.assertEqual(
          inputmanifest.LoadManifest(str(path)), ValidManifest())


class InputSnapshotTest(absltest.TestCase):

  def setUp(self):
    super().setUp()
    self.tmp = tempfile.TemporaryDirectory()
    root = pathlib.Path(self.tmp.name)
    self.policy_root = root / 'policies'
    self.definitions_root = root / 'def'
    (self.policy_root / 'pol').mkdir(parents=True)
    (self.policy_root / 'includes').mkdir()
    self.definitions_root.mkdir()
    (self.policy_root / 'pol/a.pol').write_bytes(b'policy a\n')
    (self.policy_root / 'pol/b.pol').write_bytes(b'policy b\n')
    (self.policy_root / 'includes/x.inc').write_bytes(b'include x\n')
    (self.definitions_root / 'NET.net').write_bytes(b'NET = 10.0.0.0/8\n')
    self.snapshot = inputmanifest.InputSnapshot(
        str(self.policy_root), str(self.definitions_root))

  def tearDown(self):
    self.tmp.cleanup()
    super().tearDown()

  def test_reads_use_digest_bytes_and_relative_paths(self):
    data = self.snapshot.ReadPolicyFile('pol/a.pol')
    self.assertEqual(data, b'policy a\n')
    self.snapshot.ReadPolicyFile(
        str(self.policy_root / 'pol/b.pol'))
    self.snapshot.ReadPolicyFile('includes/x.inc')
    self.snapshot.ReadDefinitionFile('NET.net')

    records = self.snapshot.FileRecords()
    self.assertEqual([(r['root'], r['path']) for r in records], [
        ('definitions', 'NET.net'),
        ('policy', 'includes/x.inc'),
        ('policy', 'pol/a.pol'),
        ('policy', 'pol/b.pol'),
    ])
    by_key = {(r['root'], r['path']): r['sha256'] for r in records}
    self.assertEqual(
        by_key[('policy', 'pol/a.pol')],
        hashlib.sha256(b'policy a\n').hexdigest())
    self.assertEqual(
        by_key[('definitions', 'NET.net')],
        hashlib.sha256(b'NET = 10.0.0.0/8\n').hexdigest())

  def test_repeated_reads_return_cached_bytes(self):
    first = self.snapshot.ReadPolicyFile('pol/a.pol')
    (self.policy_root / 'pol/a.pol').write_bytes(b'changed on disk\n')
    second = self.snapshot.ReadPolicyFile('pol/a.pol')
    self.assertEqual(first, second)
    self.assertEqual(second, b'policy a\n')

  def test_reads_outside_root_rejected(self):
    outside = pathlib.Path(self.tmp.name) / 'escape.pol'
    outside.write_bytes(b'nope')
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'outside'):
      self.snapshot.ReadPolicyFile(str(outside))
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'outside'):
      self.snapshot.ReadPolicyFile('pol/../../escape.pol')
    with self.assertRaises(inputmanifest.ManifestError):
      self.snapshot.ReadPolicyFile('pol/missing.pol')

  def test_policy_records_sorted_and_relative(self):
    entries = [
        self.policy_root / 'pol/b.pol',
        self.policy_root / 'pol/a.pol',
    ]
    self.assertEqual(
        self.snapshot.PolicyRecords(entries),
        ['pol/a.pol', 'pol/b.pol'])

  def test_build_and_serialize_manifest(self):
    entries = [self.policy_root / 'pol/a.pol']
    self.snapshot.ReadPolicyFile('pol/a.pol')
    self.snapshot.ReadDefinitionFile('NET.net')
    manifest = self.snapshot.BuildManifest(entries)
    self.assertEqual(manifest['policies'], ['pol/a.pol'])
    self.assertEqual(
        [(f['root'], f['path']) for f in manifest['files']],
        [('definitions', 'NET.net'), ('policy', 'pol/a.pol')])

    serialized = self.snapshot.SerializeManifest(entries)
    self.assertEqual(
        json.loads(serialized), manifest)
    # Re-serializing is deterministic.
    self.assertEqual(
        serialized, self.snapshot.SerializeManifest(entries))
    # Output is valid UTF-8 ending in a single trailing newline.
    serialized.encode('utf-8').decode('utf-8')
    self.assertTrue(serialized.endswith('\n'))
    self.assertFalse(serialized.endswith('\n\n'))

  def test_verify_matches_identical_inputs(self):
    entries = [self.policy_root / 'pol/a.pol']
    self.snapshot.ReadPolicyFile('pol/a.pol')
    self.snapshot.ReadDefinitionFile('NET.net')
    manifest = self.snapshot.BuildManifest(entries)
    self.assertIsNone(self.snapshot.Verify(manifest, entries))

  def test_verify_detects_digest_mismatch(self):
    entries = [self.policy_root / 'pol/a.pol']
    self.snapshot.ReadPolicyFile('pol/a.pol')
    manifest = self.snapshot.BuildManifest(entries)
    manifest['files'][0]['sha256'] = '0' * 64
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'mismatch'):
      self.snapshot.Verify(manifest, entries)

  def test_verify_detects_missing_and_extra_files(self):
    entries = [self.policy_root / 'pol/a.pol']
    self.snapshot.ReadPolicyFile('pol/a.pol')
    self.snapshot.ReadDefinitionFile('NET.net')
    manifest = self.snapshot.BuildManifest(entries)

    # Extra file read during compilation but absent from the manifest.
    self.snapshot.ReadPolicyFile('pol/b.pol')
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'unlisted'):
      self.snapshot.Verify(manifest, entries)

    # Missing input: snapshot without the definition file.
    fresh = inputmanifest.InputSnapshot(
        str(self.policy_root), str(self.definitions_root))
    fresh.ReadPolicyFile('pol/a.pol')
    with self.assertRaisesRegex(inputmanifest.ManifestError, 'missing'):
      fresh.Verify(manifest, entries)

  def test_verify_detects_policy_entry_differences(self):
    entries = [self.policy_root / 'pol/a.pol']
    self.snapshot.ReadPolicyFile('pol/a.pol')
    manifest = self.snapshot.BuildManifest(entries)

    other = [self.policy_root / 'pol/b.pol']
    self.snapshot.ReadPolicyFile('pol/b.pol')
    with self.assertRaisesRegex(inputmanifest.ManifestError,
                                'policy entry list'):
      self.snapshot.Verify(manifest, other)


if __name__ == '__main__':
  absltest.main()
