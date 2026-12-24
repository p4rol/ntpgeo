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
# fish completions for ntpgeoctl(8). The package puts this file in
# /usr/local/share/fish/vendor_completions.d, where fish finds the
# completions of the programs it does not come with. It needs fish 3.7 or
# later, for commandline -x.
#
# tests/test_fish.sh checks that each command, option and value of the
# usage is here, and tries the completions with fish if it is installed.

# The options before the command: the getopt(3) string in ntpgeoctl.c. A
# letter before a ":" takes a value.
function __ntpgeoctl_optstring
    echo f:s:S:
end

# The options of live: the getopt(3) string in attach.c.
function __ntpgeoctl_live_optstring
    echo o:r:
end

# Reads the words before the cursor as ntpgeoctl does. Prints, one a line:
# the command ("-" while there is none), "yes" while options can still
# come (ntpgeoctl's before the command, live's after it), the number of
# arguments after the command, and "yes" if -s was given.
function __ntpgeoctl_parse
    set -l words (commandline -xpc)
    set -l command -
    set -l options yes
    set -l nargs 0
    set -l show no
    set -l optstring (string split '' -- (__ntpgeoctl_optstring))
    set -l i 2
    while test $i -le (count $words)
        set -l word $words[$i]
        set i (math $i + 1)
        if test "$word" = --; and test $options = yes
            set options no
        else if test $options = no; or test "$word" = -; or not string match -q -- '-*' $word
            if test $command = -
                # The command: live has options of its own
                set command $word
                set options no
                if test $command = live
                    set options yes
                    set optstring (string split '' -- (__ntpgeoctl_live_optstring))
                end
            else
                set options no
                set nargs (math $nargs + 1)
            end
        else
            # A word of options, such as -Ss: a letter that takes a value
            # takes the rest of the word, or else the next word
            set -l letters (string split '' -- (string sub -s 2 -- $word))
            for j in (seq (count $letters))
                set -l k (contains -i -- $letters[$j] $optstring)
                test -n "$k" -a "$letters[$j]" != ":"; or continue
                set -l next $optstring[(math $k + 1)]
                test "$next" = ":"; or continue
                test $command = - -a $letters[$j] = s; and set show yes
                if test -z "$(string sub -s (math $j + 2) -- $word)"
                    set i (math $i + 1)
                end
                break
            end
        end
    end
    printf '%s\n' $command $options $nargs $show
end

# What -s shows.
function __ntpgeoctl_shows
    printf '%s\t%s\n' status 'the version, uptime, health and counts'
    printf '%s\t%s\n' memory 'the address memory budget and the addresses kept'
    printf '%s\t%s\n' all both
end

# True when there is no command yet, and -s was not given.
function __ntpgeoctl_needs_command
    set -l p (__ntpgeoctl_parse)
    test "$p[1]" = -; and test "$p[4]" = no
end

# True when the command is one of those given ("-" for none yet), and
# options can still come.
function __ntpgeoctl_using
    set -l p (__ntpgeoctl_parse)
    contains -- "$p[1]" $argv; and test "$p[2]" = yes
end

# True when the command is the first argument, and the number of its
# arguments is the second.
function __ntpgeoctl_args
    set -l p (__ntpgeoctl_parse)
    test "$p[1]" = $argv[1]; and test "$p[3]" = $argv[2]
end

complete -c ntpgeoctl -f

# The commands
complete -c ntpgeoctl -n __ntpgeoctl_needs_command -a tracking -d 'keep individual client addresses, or stop'
complete -c ntpgeoctl -n __ntpgeoctl_needs_command -a memory -d 'set the address memory budget'
complete -c ntpgeoctl -n __ntpgeoctl_needs_command -a live -d 'the live display of the running capture'

# Their arguments
complete -c ntpgeoctl -n '__ntpgeoctl_args tracking 0' -a on -d 'keep individual client addresses'
complete -c ntpgeoctl -n '__ntpgeoctl_args tracking 0' -a off -d 'stop keeping them; counts go on'

# The options before the command
complete -c ntpgeoctl -n '__ntpgeoctl_using -' -s f -r -F -d 'for live: the configuration file'
complete -c ntpgeoctl -n '__ntpgeoctl_using -' -s s -x -a '(__ntpgeoctl_shows)' -d "show the capture's state"
complete -c ntpgeoctl -n '__ntpgeoctl_using -' -s S -r -F -d 'the control socket, not /var/run/ntpgeo.sock'

# The options of live
complete -c ntpgeoctl -n '__ntpgeoctl_using live' -s o -x -a 'auto compact full plain' -d 'the live layout'
complete -c ntpgeoctl -n '__ntpgeoctl_using live' -s r -x -d 'how often the live display redraws, in seconds'
