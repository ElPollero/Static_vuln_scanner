# Test dead code elimination with constant conditions
if False:
    x = source()
    sink(x)

# Should detect this one
if True:
    y = source()
    sink(y)

# Complex dead code
if False:
    z = source()
else:
    z = "safe"
sink(z)
