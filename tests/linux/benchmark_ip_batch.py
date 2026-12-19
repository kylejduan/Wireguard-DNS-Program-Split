# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare read-only IPv4 listings using loopback. Print timings only."""
import resource
import time

from wg_program_split.inventory import _decode_ipv4_health, _IP_HEALTH_BATCH, _json, run_command


def separate():
    return {
        'routes': _json(run_command, 'ip', '-j', '-4', 'route', 'show', 'table', 'all'),
        'rules': _json(run_command, 'ip', '-j', '-4', 'rule', 'show'),
        'addresses': _json(run_command, 'ip', '-j', '-4', 'address', 'show', 'dev', 'lo'),
    }


def batched():
    text = run_command(('ip', '-j', '-4', '-batch', '-'), input=_IP_HEALTH_BATCH.replace('wgps0', 'lo'))
    return _decode_ipv4_health(text, 'lo')


def cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.process_time() + usage.ru_utime + usage.ru_stime


def main():
    for index in range(8):
        expected = separate()
        if batched() != expected:
            raise RuntimeError('loopback listings differ or batch mode unsupported')
        for operation in ((separate, batched) if index % 2 == 0 else (batched, separate)):
            start_cpu = cpu()
            start = time.perf_counter()
            for _ in range(25):
                if operation() != expected:
                    raise RuntimeError('inventory changed or result mismatch')
            wall_ms = (time.perf_counter() - start) * 1000 / 25
            cpu_ms = (cpu() - start_cpu) * 1000 / 25
            print(index, operation.__name__, cpu_ms, wall_ms)


if __name__ == '__main__':
    main()
