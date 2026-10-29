# HM-Keygen

This signer creates the flat HoneyMesh license format used by 2.3.6-rc2 and later. It uses an **existing** Ed25519 keypair; it never creates or prints a private key. The HoneyMesh build must trust the matching public key.

```bash
go run . \
  --private-key ./honeymesh_private.key \
  --public-key ./honeymesh_public.key \
  --output ./customer-license.json \
  --cluster-id CUSTOMER_CLUSTER_ID \
  --tier pro \
  --max-nodes 3 \
  --duration 8760h
```

The output file is created with mode `0600`. The command refuses to overwrite an existing file, and it checks that the private and public keys match. The signature covers `cluster_id|expires_at|max_nodes|TIER`, with an RFC3339 UTC expiry and uppercase tier. Keep the private key out of release archives and test evidence. Use a new output path for each license.
