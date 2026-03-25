# Test constant propagation - operations on constants are safe
x = 1 + 2
sink(x)

# Tainted operation
y = source() + 1
sink(y)

# Mixed operation
z = source() + "const"
sink(z)
