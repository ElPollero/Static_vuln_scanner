u = get_user()
a = get_admin()
# res contains taint from Pattern A AND Pattern B
res = u + a 

# This sink is dangerous for both patterns
log(res)