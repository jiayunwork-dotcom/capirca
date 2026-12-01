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
#
"""Input manifests for reproducible, reviewed aclgen runs.

A manifest records every byte-level input of an aclgen compilation: the policy
files selected as compilation entries and the complete, recursively expanded
set of policy includes and naming definition files read during the run.

Manifests are UTF-8 encoded JSON documents with two arrays:

* ``policies``: policy entry paths, relative to the policy root
  (``--base_directory``), using ``/`` separators and sorted lexicographically.
* ``files``: one record per input file with ``root`` (``policy`` or
  ``definitions``), ``path`` relative to that root and the lowercase hex
  SHA-256 digest of the file's raw bytes. Records are unique and sorted by
  ``(root, path)``.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
from typing import Any, Dict, List, Sequence, Tuple

POLICY_ROOT = 'policy'
DEFINITIONS_ROOT = 'definitions'
_ROOTS = (POLICY_ROOT, DEFINITIONS_ROOT)

_SHA256_RE = re.compile(r'[0-9a-f]{64}')
FileKey = Tuple[str, str]
FileRecord = Dict[str, str]
# A filesystem path accepted by snapshot reads: an os.PathLike or a string.
PathLikeOrStr = 'os.PathLike[str] | str'


class ManifestError(Exception):
  """Raised when a manifest is invalid or does not match the compiled inputs."""


def ValidateRelativePath(value: Any) -> str:
  """Validate a manifest path: relative, ``/``-separated, no empty/`.`/`..` parts.

  Args:
    value: candidate path from a manifest.

  Returns:
    The validated path.

  Raises:
    ManifestError: if the path is not a string, is absolute, uses backslashes
      or contains empty, ``.`` or ``..`` segments.
  """
  if not isinstance(value, str) or not value:
    raise ManifestError('manifest paths must be non-empty strings, got: %r' %
                        (value,))
  if os.path.isabs(value) or '\\' in value:
    raise ManifestError(
        'manifest path %r must be relative and use "/" separators' % value)
  parts = value.split('/')
  if any(part in ('', '.', '..') for part in parts):
    raise ManifestError(
        'manifest path %r must not contain empty, "." or ".." segments' %
        value)
  return value


def ValidateManifest(data: Any) -> Dict[str, Any]:
  """Validate the structure and contents of a parsed manifest.

  Args:
    data: parsed JSON value.

  Returns:
    The validated manifest dictionary.

  Raises:
    ManifestError: if any required field is missing, malformed, duplicated or
      not sorted as required by the manifest format.
  """
  if not isinstance(data, dict) or set(data) != {'policies', 'files'}:
    raise ManifestError(
        'manifest must be a JSON object with exactly "policies" and "files" '
        'arrays, got: %r' % (type(data).__name__,))

  policies = data['policies']
  all_strings = all(isinstance(item, str) for item in policies)
  if not isinstance(policies, list) or not all_strings:
    raise ManifestError('manifest "policies" must be an array of strings')
  if len(set(policies)) != len(policies):
    raise ManifestError('manifest "policies" contains duplicate entries')
  for policy in policies:
    ValidateRelativePath(policy)
  if policies != sorted(policies):
    raise ManifestError('manifest "policies" must be sorted lexicographically')

  files = data['files']
  if not isinstance(files, list):
    raise ManifestError('manifest "files" must be an array')
  keys: List[FileKey] = []
  for record in files:
    if not isinstance(record, dict) or set(record) != {
        'root', 'path', 'sha256'
    }:
      raise ManifestError(
          'each manifest file record must have exactly "root", "path" and '
          '"sha256" fields, got: %r' % (record,))
    root = record['root']
    if root not in _ROOTS:
      raise ManifestError(
          'manifest file root %r must be one of %s' % (root, _ROOTS))
    path = ValidateRelativePath(record['path'])
    sha256 = record['sha256']
    if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
      raise ManifestError(
          'manifest digest for %s/%s must be 64 lowercase hex characters' %
          (root, path))
    keys.append((root, path))
  if len(set(keys)) != len(keys):
    raise ManifestError(
        'manifest "files" contains duplicate (root, path) entries')
  if keys != sorted(keys):
    raise ManifestError('manifest "files" must be sorted by (root, path)')

  return data


def LoadManifest(path: str) -> Dict[str, Any]:
  """Read and validate a UTF-8 JSON manifest from disk.

  Args:
    path: filesystem path to the manifest.

  Returns:
    The validated manifest dictionary.

  Raises:
    ManifestError: if the file cannot be read, decoded or parsed as a valid
      manifest.
  """
  try:
    raw = pathlib.Path(path).read_bytes()
    data = json.loads(raw.decode('utf-8'))
  except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
    raise ManifestError('unable to read manifest %s: %s' % (path, e))
  return ValidateManifest(data)


class InputSnapshot:
  """Reads and remembers the raw bytes of every compiled input.

  All reads (entry policies, recursively expanded includes and naming
  definition files) go through a snapshot so that:

  * the bytes that are hashed are exactly the bytes handed to the parsers;
  * every worker reads the same content even if a file changes on disk;
  * the manifest can be built or checked from one consistent record.

  Instances only hold plain paths and byte strings, so they are picklable and
  can be passed to renderer worker processes.
  """

  def __init__(self, policy_root: str, definitions_root: str):
    """Initialize a snapshot rooted at the given directories.

    Args:
      policy_root: base directory for policy and include files.
      definitions_root: directory containing naming definition files.
    """
    self._roots = {
        POLICY_ROOT: pathlib.Path(policy_root).resolve(),
        DEFINITIONS_ROOT: pathlib.Path(definitions_root).resolve(),
    }
    self._files: Dict[FileKey, bytes] = {}

  def _RelativeToRoot(
      self, root_key: str, path: PathLikeOrStr
  ) -> Tuple[pathlib.Path, pathlib.Path]:
    """Resolve path under root_key; return the absolute and relative paths."""
    root = self._roots[root_key]
    candidate = pathlib.Path(path)
    if not candidate.is_absolute():
      candidate = root / candidate
    resolved = candidate.resolve()
    try:
      relative = resolved.relative_to(root)
    except ValueError:
      raise ManifestError(
          'input file %s resolves outside the %s root %s' %
          (path, root_key, root))
    return resolved, relative

  def _Read(self, root_key: str, path: PathLikeOrStr) -> bytes:
    resolved, relative = self._RelativeToRoot(root_key, path)
    key = (root_key, relative.as_posix())
    if key not in self._files:
      try:
        self._files[key] = resolved.read_bytes()
      except OSError as e:
        raise ManifestError('unable to read input file %s: %s' % (path, e))
    return self._files[key]

  def ReadPolicyFile(self, path: PathLikeOrStr) -> bytes:
    """Read a policy or include file from the policy root."""
    return self._Read(POLICY_ROOT, path)

  def ReadDefinitionFile(self, path: PathLikeOrStr) -> bytes:
    """Read a naming definition file from the definitions root."""
    return self._Read(DEFINITIONS_ROOT, path)

  def PolicyRecords(self, entries: Sequence[PathLikeOrStr]) -> List[str]:
    """Return the sorted, root-relative entry paths for the given policies."""
    _, relative_paths = self._RootRelativeKeys(POLICY_ROOT, entries)
    return sorted(relative_paths)

  def _RootRelativeKeys(
      self, root_key: str, entries: Sequence[PathLikeOrStr]
  ) -> Tuple[List[FileKey], List[str]]:
    keys: List[FileKey] = []
    relative_paths: List[str] = []
    for entry in entries:
      _, relative = self._RelativeToRoot(root_key, entry)
      posix_path = relative.as_posix()
      keys.append((root_key, posix_path))
      relative_paths.append(posix_path)
    return keys, relative_paths

  def FileRecords(self) -> List[FileRecord]:
    """Return sorted manifest records for every file read so far."""
    return [{
        'root': root,
        'path': path,
        'sha256': hashlib.sha256(data).hexdigest()
    } for (root, path), data in sorted(self._files.items())]

  def BuildManifest(self, entries: Sequence[PathLikeOrStr]) -> Dict[str, Any]:
    """Build a manifest dictionary for the given policy entry files."""
    return {
        'policies': self.PolicyRecords(entries),
        'files': self.FileRecords(),
    }

  def SerializeManifest(self, entries: Sequence[PathLikeOrStr]) -> str:
    """Build and serialize the manifest as canonical UTF-8 JSON text."""
    return json.dumps(
        self.BuildManifest(entries), ensure_ascii=False, indent=2) + '\n'

  def Verify(self, manifest: Dict[str, Any],
             entries: Sequence[PathLikeOrStr]) -> None:
    """Verify entry list, file set and per-file digests against a manifest.

    Args:
      manifest: a validated manifest as returned by LoadManifest.
      entries: the policy entry files selected for this compilation.

    Raises:
      ManifestError: if the entry lists differ, files are missing or extra, or
        any recorded digest does not match the bytes read.
    """
    actual_policies = self.PolicyRecords(entries)
    expected_policies = list(manifest['policies'])
    if actual_policies != expected_policies:
      missing = sorted(set(expected_policies) - set(actual_policies))
      extra = sorted(set(actual_policies) - set(expected_policies))
      raise ManifestError(
          'policy entry list does not match the manifest (missing: %s, '
          'extra: %s)' % (missing or 'none', extra or 'none'))

    actual_files = {(root, path): hashlib.sha256(data).hexdigest()
                    for (root, path), data in self._files.items()}
    expected_files = {(record['root'], record['path']): record['sha256']
                      for record in manifest['files']}

    missing_files = sorted(set(expected_files) - set(actual_files))
    extra_files = sorted(set(actual_files) - set(expected_files))
    mismatched = sorted(
        key for key in (set(expected_files) & set(actual_files))
        if expected_files[key] != actual_files[key])
    problems = []
    if missing_files:
      problems.append('missing inputs: %s' %
                      [root + '/' + path for root, path in missing_files])
    if extra_files:
      problems.append('unlisted inputs: %s' %
                      [root + '/' + path for root, path in extra_files])
    if mismatched:
      problems.append('digest mismatches: %s' %
                      [root + '/' + path for root, path in mismatched])
    if problems:
      raise ManifestError('input manifest verification failed: %s' %
                          '; '.join(problems))
