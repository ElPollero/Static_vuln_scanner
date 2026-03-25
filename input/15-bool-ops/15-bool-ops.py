# If source() is falsy, x becomes "safe", but if truthy, it's tainted.
# A conservative analyzer must assume x is tainted.
x = source() or "safe"
sink(x)

# 'and' also propagates taint (e.g., source() and 1)
y = source() and 1
sink(y)
