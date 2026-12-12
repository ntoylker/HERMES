"""Fakenet probe (benign): does nothing on the network for twenty seconds. The control: the peer must report NOTHING for it,
whatever the sample VM's own services (time sync, resolver) say to the peer in the background."""
import time

time.sleep(20)
print("LEDGER idle", flush=True)
