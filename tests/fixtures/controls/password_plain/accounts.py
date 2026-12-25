def create_user(db, request):
    User.create(email=request.form["email"], password=request.form["password"])
