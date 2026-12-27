"""The runner's own arithmetic: a suite no shard holds is a suite CI never runs."""
import runtests


def test_every_suite_is_in_exactly_one_shard():
    for n in (1, 2, 4, 5, 300):
        for jobs in (1, 3):
            got = [s for i in range(1, n + 1) for s in runtests.shard_of(i, n, jobs)]
            assert sorted(got) == sorted(runtests.SUITES)


def test_the_tables_name_real_suites():
    named = runtests.SERIAL | runtests.SECONDS.keys() | runtests.SUITE_ENV.keys()
    assert named <= set(runtests.SUITES)


def test_a_suite_that_names_the_server_gets_one():
    assert runtests.needs_server("tests/webtest.py")
    assert runtests.needs_server("tests/authtest.py")
    assert not runtests.needs_server("tests/hosttest.py")
