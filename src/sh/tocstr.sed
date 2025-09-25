# Turns a shell file into the body of a C string constant.
s/\\/\\\\/g
s/"/\\"/g
s/^/"/
s/$/\\n"/
