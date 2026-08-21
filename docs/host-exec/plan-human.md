The witness generator node off zilkworm core

We want to add some host-db run path to z6m behind a flag #HOST_EXEC. This is meant to be used to serve witness generation within zilkworm. The witness is composed of all the state reads including trie reads during the exeuction of the block that gets wrapped and converted to the mfbd format.

- Connects with a consensus client such as Lighthouse
- Serves EngineAPI requests for block finalization: CL fetches and drives the chain. EL is assumed to be starting from a fixed point
- Sync: starts with a certain state-dump file (flat) obtained from another instance or from Erigon. Every block is run and the state updated from the statediff obtained at the end.
- Execution: A host-sync execution path behind a flag that would translate every call to the DirectState functions to a db lookup. At the end the entire set of writes in the state_transition before check_root becomes the part of db update set (behind the same flag). Each modified fold becomes a part of the node_store write set. 
- Host DB: has two parts: plain-key indexed accounts and storage db, hashed node assisted node_store. The node_store is where the trie parts are
- Witness-generation: All the read operations to DirectState are recorded under the flag. That becomes the witness read-set
- DB update: The internal DB is updated with the write set that includes the trie writes as well as the state writes.
- Choice of DB: Something fast and lightweight that can be exported easily to a flat file. We would like the DB to be easily be snapshotted against block numbers. So at any point it can be exported with the canonical block number and timestamp for the chain. It could contain some metadata.
- No need for p2p syncing within the project
- Add option to fetch block via ws and http node (another EL node)
- Add support for debug_executionWitness endpoint RPC
- Look at ./silkworm for hints at how to implement the RPC parts only from a library functions pov (the codebase has diverged much). Only for hints
- Look at ./erigon to investigate if the entire state data and trie data can be easily exported to a raw file.
- Persist plans and other documents in ./z6m/temp

Let's begin the initial design