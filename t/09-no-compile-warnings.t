#!/usr/bin/env perl
# Every module of the distribution must compile without a single warning, on
# every perl it supports. Older perls warn about constructs newer ones accept
# silently (perl 5.16 to 5.20: 'Ambiguous use of -TAG_SIZE resolved as
# -&TAG_SIZE()'), and a warning at load time lands on every caller's stderr.
use strict;
use warnings;
use Test::More;
use File::Find ();
use File::Spec ();
use File::Temp ();
use IPC::Open3 ();

my @modules;
File::Find::find(
    {
        no_chdir => 1,
        wanted   => sub {
            return unless /\.pm\z/;
            my $rel = File::Spec->abs2rel($_, 'lib');
            $rel =~ s/\.pm\z//;
            push @modules, join '::', File::Spec->splitdir($rel);
        },
    },
    'lib',
);
@modules = sort @modules;

ok(scalar(@modules) >= 6, 'found the modules under lib/') or diag("@modules");

my @inc = map { "-I$_" } grep { !ref } @INC;

# The child perl runs without a shell: cmd.exe does not know ' as a quote, so
# the code lives in a script file and every argument is its own list element.
# Compile errors and warnings both go to the child's STDOUT, which we capture.
my $dir    = File::Temp::tempdir(CLEANUP => 1);
my $script = File::Spec->catfile($dir, 'load.pl');
open my $fh, '>', $script or die "Cannot write $script: $!";
print $fh <<'CODE';
BEGIN {
    open STDERR, '>&', \*STDOUT or die "Cannot dup STDOUT: $!";
    # Any warning raised while the module compiles ends the child with
    # status 3 and shows up in its output.
    $SIG{__WARN__} = sub { print "WARNING: @_"; exit 3 };
}
my $module = shift;
eval "require $module; 1" or do { print $@; exit 2 };
print "loaded\n";
CODE
close $fh or die "Cannot close $script: $!";

for my $module (@modules) {
    my $pid = IPC::Open3::open3(my $in, my $child, undef, $^X, '-w', @inc, $script, $module);
    my $out = do { local $/; <$child> };
    waitpid($pid, 0);
    my $status = $? >> 8;
    $out =~ s/\r\n/\n/g;
    is($out, "loaded\n", "$module compiles without any warning")
        or diag("exit status $status");
}

done_testing;
