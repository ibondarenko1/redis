start_server {tags {"landlock external:skip"} overrides {landlock-enabled yes appendonly yes save ""}} {
    if {[count_log_message 0 "Access to files is restricted with Landlock"]} {
        # The configuration files of the test servers are in $::tmproot, so
        # everything below it can be written.
        set outside [exec mktemp -d]
        set inside [lindex [r config get dir] 1]

        test {Landlock: Persistence and CONFIG REWRITE work} {
            r set foo bar
            r bgrewriteaof
            waitForBgrewriteaof r
            assert_equal {ok} [s aof_last_bgrewrite_status]
            r bgsave
            waitForBgsave r
            assert_equal {ok} [s rdb_last_bgsave_status]
            assert_equal {OK} [r save]
            assert_equal {OK} [r config rewrite]
            r debug loadaof
            assert_equal {bar} [r get foo]
        }

        test {Landlock: Files outside of the allowed directories can't be written} {
            r config set dir $outside
            assert_error {ERR*} {r save}
            assert_equal 0 [llength [glob -nocomplain -directory $outside *]]
            r bgsave
            waitForBgsave r
            assert_equal {err} [s rdb_last_bgsave_status]
            r config set dir $inside
            assert_equal {OK} [r save]
        }

        test {Landlock: Files outside of the allowed directories can't be read} {
            file copy -force $inside/dump.rdb $outside/dump.rdb
            r config set appendonly no
            r config set dir $outside
            assert_error {ERR*} {r debug reload nosave}
            r config set dir $inside
        }

        test {Landlock: Programs can't be executed} {
            assert_error {ERR failed to restart the server*} {r debug restart}
            assert_equal {PONG} [r ping]
        }

        start_server [list overrides [list landlock-enabled yes landlock-write-paths $outside]] {
            test {Landlock: landlock-write-paths allows another directory} {
                set dir [lindex [r config get dir] 1]
                r config set dir $outside
                assert_equal {OK} [r save]
                r config set dir $dir
                assert_equal $outside [lindex [r config get landlock-write-paths] 1]
                r config rewrite
                assert_equal 1 [count_message_lines [srv 0 config_file] "landlock-write-paths"]
            }
        }

        test {Landlock: A path that doesn't exist is an error} {
            catch {exec src/redis-server --port 0 --landlock-enabled yes --landlock-read-paths /does/not/exist} err
            assert_match {*Can't open the path '/does/not/exist' of landlock-read-paths: No such file or directory*} $err
            catch {exec src/redis-server --port 0 --landlock-enabled yes --landlock-read-paths relative} err
            assert_match {*The paths must be absolute*} $err
        }

        file delete -force $outside
    }
}
