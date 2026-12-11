# Security boundary

Vaultsill works on local files selected by the operator. It reads file contents as data and never runs restored files. Snapshots are integrity manifests, and retaining or signing a trusted manifest belongs to the operator.

Restore uses a private, exclusively created directory inside the chosen scratch parent. The default parent is the operating system's temporary directory. Files are created exclusively and read back against the manifest. Links follow a directory-contained relative grammar and are created after files. Use a trusted, quiescent local filesystem. Rooted operations constrain traversal. A user with permission to rewrite an entire vault can replace its objects and manifests together.

Report potential defects through private repository vulnerability reporting where available. Use synthetic paths and data.
