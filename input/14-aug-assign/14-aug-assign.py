x = "safe_string"
# The tool might think x is still safe after this line if it ignores AugAssign
x += source()

sink(x)