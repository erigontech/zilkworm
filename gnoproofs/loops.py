"""Thread run cycle that survives any exception from one step."""
import time
import traceback

BACKOFF_MAX_S = 60.0


def forever(name, step, interval, sleep=time.sleep, stop=lambda: False):
    fails = 0
    while not stop():
        try:
            step()
            fails = 0
        except Exception as e:
            fails += 1
            wait = min(BACKOFF_MAX_S, max(interval, 1.0) * 2 ** min(fails, 6))
            print(f"{name}: step failed ({type(e).__name__}: {e}), retry in {wait:.0f} s", flush=True)
            if fails == 1:
                traceback.print_exc()
            sleep(wait)
            continue
        sleep(interval)
