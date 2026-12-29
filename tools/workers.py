"""Jobs for processes of their own, each with a limit of time: what tools/exe2c.py asks the decompiler with.

The limit is of the processor's time that a job takes in its process, and not of the clock on the wall: a machine that has other
work to do does not stop a job sooner. The process ends itself there (setitimer, whose signal is not caught), wherever it is, also
in the compiler's own code, and another takes its place; so a job that never ends, or that brings its process down, costs its own
result and no other's. One that waits without computing is stopped after WALL times the limit.

What a job gives is handed to `keep` as soon as it is there, in any order; the results come back in the order of the jobs."""
import multiprocessing as mp, os, pickle, signal, threading, time
from multiprocessing import connection

WALL = 20
SAY = 30                                                        # seconds between two lines that say how far it is


class Late:
    """in the place of a result: there is none, and why. limit: the seconds it had; None: its process ended by itself"""
    def __init__(s, why, limit=None): s.why = why; s.limit = limit


def _alone(parent):
    """ends the process when the one that began it is gone: nobody waits for what it does"""
    while os.getppid() == parent: time.sleep(2)
    os._exit(1)


def _serve(conn, start, args, parent):
    """in the worker: one job after another"""
    try:
        threading.Thread(target=_alone, args=(parent,), daemon=True).start()
        start(*args); conn.send(('ready', None))
        timer = getattr(signal, 'setitimer', None)
        if timer: signal.signal(signal.SIGPROF, signal.SIG_DFL)
        while True:
            m = conn.recv()
            if m is None: return
            run, job, limit = m
            if timer and limit: timer(signal.ITIMER_PROF, limit)
            try: r = 'done', run(job)
            except Exception as x: r = 'failed', x
            if timer: timer(signal.ITIMER_PROF, 0)
            try: conn.send(r)
            except (pickle.PicklingError, TypeError, AttributeError) as x: conn.send(('failed', RuntimeError(f'{type(x).__name__}: {x}')))
    except (EOFError, KeyboardInterrupt, BrokenPipeError): pass
    except Exception as x: conn.send(('broken', RuntimeError(f'{type(x).__name__}: {x}')))


class _Worker:
    def __init__(s, start, args):
        ctx = mp.get_context('spawn'); s.conn, theirs = ctx.Pipe(); s.p = ctx.Process(target=_serve, args=(theirs, start, args, os.getpid()), daemon=True); s.p.start(); theirs.close(); s.job = None; s.ready = False; s.since = 0

    def give(s, n, run, job, limit): s.job = n; s.limit = limit; s.since = time.time(); s.conn.send((run, job, limit))

    def stop(s):
        s.conn.close()
        if s.p.is_alive(): s.p.kill()
        s.p.join()


def work(jobs, run, start, args, workers, limit=lambda job: 0, group=lambda job: None, late={}, keep=None, say=None, every=SAY):
    """{key: result} of the jobs (key, ...): run(job) gives (key, result). limit(job): seconds, 0: none. group(job): what jobs that stand or fall together have
    in common, or None: once one of them has passed its limit, the others with no longer one are not begun. late: {group: the limit it is known to have passed}, and
    what is found is added. keep(job, result): called for each result when it is there, a Late too, but not for the jobs that were not begun. say(done, all, [(job, seconds)]): now and then"""
    todo = list(range(len(jobs)))[::-1]; got = {}; W = []; t = time.time()
    why = lambda l: f'it was stopped at the limit of time, {l:g} seconds'

    def next_job():
        while todo:
            n = todo.pop(); l = limit(jobs[n]) or 0; g = group(jobs[n])
            if l and g is not None and late.get(g, 0) >= l: got[n] = Late(why(late[g]), late[g]); continue
            return n, l
        return None

    def over(w):
        """a worker's job has no result: its process is gone, or has to go"""
        n, l, g = w.job, w.limit, group(jobs[w.job]); passed = l and (w.p.exitcode in (None, -getattr(signal, 'SIGPROF', 27)))
        if passed and g is not None: late[g] = max(late.get(g, 0), l)
        got[n] = Late(why(l), l) if passed else Late(f'its process ended, with {w.p.exitcode}')
        if keep: keep(jobs[n], got[n])

    try:
        while todo or any(w.job is not None for w in W):
            # as many as there is work for
            busy = sum(w.job is not None for w in W)
            while len(W) < min(workers, busy + len(todo)): W.append(_Worker(start, args))
            for w in W:
                if w.ready and w.job is None:
                    x = next_job()
                    if x is None: break
                    w.give(x[0], run, jobs[x[0]], x[1])
            if not todo and all(w.job is None for w in W): break
            for c in connection.wait([w.conn for w in W], timeout=1):
                w = next(w for w in W if w.conn is c)
                try: what, r = c.recv()
                except (EOFError, ConnectionResetError):
                    w.p.join()
                    if not w.ready: raise RuntimeError(f'a worker did not begin: it ended with {w.p.exitcode}')
                    if w.job is not None: over(w)
                    w.stop(); W.remove(w); continue
                if what in ('broken', 'failed'): raise r
                if what == 'ready': w.ready = True; continue
                n = w.job; w.job = None; got[n] = r[1]
                if keep: keep(jobs[n], r[1])
            for w in list(W):
                if w.job is not None and w.limit and time.time() - w.since > WALL * w.limit: over(w); w.stop(); W.remove(w)
            if say and time.time() - t >= every:
                t = time.time(); say(len(got), len(jobs), sorted(((jobs[w.job], t - w.since) for w in W if w.job is not None), key=lambda x: -x[1]))
    finally:
        for w in W:
            if w.job is None and w.ready:
                try: w.conn.send(None); w.p.join(1)
                except OSError: pass
            w.stop()
    return {jobs[n][0]: got[n] for n in range(len(jobs))}
