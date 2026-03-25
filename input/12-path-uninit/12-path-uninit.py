if cond:
    x = "safe"
else:
    # x is undefined here
    pass

# Usage of x here is dangerous because it might be undefined (uninitialized)
# Your tool should treat 'x' as a source here.
sink(x)