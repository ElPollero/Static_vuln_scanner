x = 0
# x is clean. 
# source() is tainted.
# The 'if' creates a Tainted Control Context.
if source():
    # x += 1 means x = x + 1.
    # The explicit values (x and 1) are clean.
    # BUT, because we are inside a tainted 'if', x must become tainted (implicitly).
    x += 1

sink(x)
