# Copyright (c) 2026 p4rol
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
# fish completions for ntpgeo(8). The package puts this file in
# /usr/local/share/fish/vendor_completions.d, where fish finds the
# completions of the programs it does not come with. ntpgeoctl has its own
# file, ntpgeoctl.fish. It needs fish 3.7 or later, for commandline -x.
#
# tests/test_fish.sh checks that each command and each option of the
# usage is here, with the hours, windows and layouts the program takes, and
# tries the completions with fish if it is installed.

# The options of every command: OPTIONS_GETOPT in options.c. A letter
# before a ":" takes a value.
function __ntpgeo_optstring
    echo 'i:r:dD:g:a:u:p:b:M:No:F:Us:l:c:A:46K:S:C:f:nvV'
end

# Reads the words before the cursor as options.c does. Prints, one a line:
# the command ("-" when the first word is an option, as in ntpgeo -n),
# "yes" while options can still come, and the number of arguments after
# the command. stats and country take one, before or after the options.
function __ntpgeo_parse
    set -l words (commandline -xpc)
    set -l command $words[2]
    set -l i 3
    if test (count $words) -lt 2; or string match -q -- '-*' $command
        set command -
        set i 2
    end
    set -l options yes
    set -l nargs 0
    # stats 24h -A 4134: the argument may come before the options
    if contains -- $command stats country; and set -q words[3]
        if not string match -q -- '-*' $words[3]
            set nargs 1
            set i 4
        end
    end
    set -l optstring (string split '' -- (__ntpgeo_optstring))
    while test $i -le (count $words)
        set -l word $words[$i]
        set i (math $i + 1)
        if test $options = no
            set nargs (math $nargs + 1)
        else if test "$word" = --
            set options no
        else if test "$word" = -; or not string match -q -- '-*' $word
            # getopt(3) stops at the first word that is not an option
            # (fish 4 has no "?" wildcard, so "-?*" would match nothing)
            set options no
            set nargs (math $nargs + 1)
        else
            # A word of options, such as -Nv or -s24: a letter that takes
            # a value takes the rest of the word, or else the next word
            set -l letters (string split '' -- (string sub -s 2 -- $word))
            for j in (seq (count $letters))
                set -l k (contains -i -- $letters[$j] $optstring)
                test -n "$k" -a "$letters[$j]" != ":"; or continue
                set -l next $optstring[(math $k + 1)]
                test "$next" = ":"; or continue
                if test -z "$(string sub -s (math $j + 2) -- $word)"
                    set i (math $i + 1)
                end
                break
            end
        end
    end
    printf '%s\n' $command $options $nargs
end

# True when no command is given yet.
function __ntpgeo_needs_command
    test (count (commandline -xpc)) -eq 1
end

# True when the command is one of those given ("-" for the options that
# come without one), and options can still come.
function __ntpgeo_using
    set -l p (__ntpgeo_parse)
    contains -- "$p[1]" $argv; and test "$p[2]" = yes
end

# True when the command is the first argument, and the number of its
# arguments is the second.
function __ntpgeo_args
    set -l p (__ntpgeo_parse)
    test "$p[1]" = $argv[1]; and test "$p[3]" = $argv[2]
end

complete -c ntpgeo -f

# The commands
complete -c ntpgeo -n __ntpgeo_needs_command -a capture -d 'collect counts into the database until stopped'
complete -c ntpgeo -n __ntpgeo_needs_command -a live -d 'collect as capture does, and show them live'
complete -c ntpgeo -n __ntpgeo_needs_command -a top -d 'which countries sent the most packets'
complete -c ntpgeo -n __ntpgeo_needs_command -a countries -d "how each country's traffic changed"
complete -c ntpgeo -n __ntpgeo_needs_command -a country -d 'the same windows for one country'
complete -c ntpgeo -n __ntpgeo_needs_command -a rate -d 'how busy the server is'
complete -c ntpgeo -n __ntpgeo_needs_command -a stats -d 'what kinds of NTP traffic arrived, from how many addresses'
complete -c ntpgeo -n __ntpgeo_needs_command -a status -d 'whether collection is working'
complete -c ntpgeo -n __ntpgeo_needs_command -a vacuum -d 'give the space retention freed back to the disk'
complete -c ntpgeo -n __ntpgeo_needs_command -a kinds -d 'how much traffic comes from addresses of known kinds'

# The arguments: the window of stats. country takes a two-letter code.
complete -c ntpgeo -n '__ntpgeo_args stats 0' -a '5m 1h 6h 24h 72h 7d' -d 'the window'

# The options without a command
complete -c ntpgeo -n '__ntpgeo_using -' -s n -d 'check the configuration file and exit'
complete -c ntpgeo -n '__ntpgeo_using -' -s V -d 'print the version'

# The options of the commands
complete -c ntpgeo -n '__ntpgeo_using - capture live top countries country rate stats status vacuum kinds' -s f -r -F -d 'the configuration file, not /etc/ntpgeo.conf'
complete -c ntpgeo -n '__ntpgeo_using capture live top countries country rate stats status vacuum kinds' -s D -r -F -d 'the SQLite database'

complete -c ntpgeo -n '__ntpgeo_using capture' -s d -d 'stay in the foreground and log to standard error'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s N -d 'count packets, but keep no individual addresses'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s v -d 'print more diagnostics'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s i -x -a '(__fish_print_interfaces)' -d 'the interface to capture from'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s b -x -d 'the capture buffer, in bytes or K/M/G'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s F -r -F -d 'read packets from a pcap file, not an interface'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s M -x -d 'the memory for address records, K/M/G'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s K -x -d 'the history kept, in days (7d) or hours (36h)'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s g -r -F -d 'the country database, in MaxMind DB format'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s a -r -F -a off -d 'the IPtoASN TSV file, or off'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s U -d 'deprecated and ignored'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s u -x -d 'deprecated and ignored'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s p -r -F -a off -d 'the PeeringDB names file, or off'
complete -c ntpgeo -n '__ntpgeo_using capture live' -s S -r -F -d 'the control socket for ntpgeoctl'

complete -c ntpgeo -n '__ntpgeo_using live' -s o -x -a 'auto compact full plain' -d 'the live layout'
complete -c ntpgeo -n '__ntpgeo_using live' -s r -x -d 'how often the live display redraws, in seconds'

complete -c ntpgeo -n '__ntpgeo_using top countries country rate kinds' -s s -x -a '1 6 12 24 48 72' -d 'the report period, in hours'
complete -c ntpgeo -n '__ntpgeo_using top kinds' -s l -x -d 'how many rows to show'
complete -c ntpgeo -n '__ntpgeo_using kinds' -s C -r -F -a off -d 'the cloud, relay and Tor ranges, or off'

complete -c ntpgeo -n '__ntpgeo_using stats' -s 4 -d 'only IPv4 traffic'
complete -c ntpgeo -n '__ntpgeo_using stats' -s 6 -d 'only IPv6 traffic'
complete -c ntpgeo -n '__ntpgeo_using stats' -s c -x -d 'only this country, as a two-letter code'
complete -c ntpgeo -n '__ntpgeo_using stats' -s A -x -d 'only this network (ASN)'
