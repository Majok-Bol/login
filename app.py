from flask import Flask,render_template,request,redirect,url_for,make_response,jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm,CSRFProtect
from wtforms import EmailField,StringField,SubmitField,PasswordField
from wtforms.validators import Email,EqualTo,InputRequired,Length
from dotenv import load_dotenv
from flask_migrate import Migrate
from datetime import timedelta
from flask_jwt_extended import(
    JWTManager,
    get_jwt_identity,
    create_access_token,
    jwt_required,
    unset_jwt_cookies,
    set_access_cookies
)
from flask_bcrypt import Bcrypt
import os
load_dotenv()
app=Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI']=os.getenv("DATABASE_URL")
app.config['SECRET_KEY']=os.getenv("CSRF_SECRET_KEY")
app.config['JWT_SECRET_KEY']=os.getenv("JWT_SECRET_KEY")
'''
JWT Settings
'''
#where to find JWT Tokens
app.config["JWT_TOKEN_LOCATION"]=["cookies"]
#set cookies name
app.config["JWT_ACCESS_COOKIE_NAME"]="access_token"
app.config["JWT_COOKIE_SECURE"]=False #true in production
app.config["JWT_COOKIE_CSRF_PROTECT"]=False #true in production
#set domain and subdomains to receive JWT cookie
app.config["JWT_COOKIE_DOMAIN"]=None
#set path
app.config["JWT_ACCESS_COOKIE_PATH"]="/"
app.config["JWT_COOKIE_SAMESITE"]="Lax"
'''
Session cookies settings
'''
#no js access
app.config["SESSION_COOKIE_HTTPONLY"]=True
#csrf protection
app.config["SESSION_COOKIE_SAMESITE"]="Lax"
app.config["SESSION_COOKIE_SECURE"]=False #true in production
#set token expiration
app.config["JWT_ACCESS_TOKEN_EXPIRES"]=timedelta(minutes=5)
'''
JWT_COOKIE_DOMAIN controls which domains/subdomains are allowed to receive the JWT cookie.

'''


#initialize flask with database
db=SQLAlchemy(app)
#handle database schema changes
migrate=Migrate()
migrate.init_app(app,db)
#initialize app with CSRF Protect
csrf=CSRFProtect()
csrf.init_app(app)
#initialize app with JWT 
jwt=JWTManager()
jwt.init_app(app)
#initialize app with bcrypt
bcrypt=Bcrypt()
bcrypt.init_app(app)
@app.route("/register",methods=["POST","GET"])
def register():
    form=RegisterForm()
    if form.validate_on_submit():
        username=form.username.data
        email=form.email.data
        password=form.password.data
        #check if user exists
        user_exists=Users.query.filter_by(username=username).first()
        email_exists=Users.query.filter_by(email=email).first()
        if user_exists:
            return jsonify({
                "message":"Username is already registered"
            })
        if email_exists:
            return jsonify({
                "message":"Email already registered"
            })
        hashed_password=bcrypt.generate_password_hash(password)
        #add user to the databse
        new_user=Users(username=username,email=email,password=hashed_password)
        db.session.add(new_user)
        #save changes to the database
        db.session.commit()
        return redirect(url_for("login"))
    return render_template("register.html",form=form)
#login
@app.route("/login",methods=["POST","GET"])
def login():
    form=LoginForm()
    if form.validate_on_submit():
        #check if user exists
        username=form.username.data
        password=form.password.data
        user_exists=Users.query.filter_by(username=username).first()
        if not user_exists:
            return jsonify({
                "message":"Username does not exist"
            })
        #check if password is invalid
        # password_exists=Users.query.filter_by(password=password).first()
        check_password_hashed=bcrypt.check_password_hash(user_exists.password,password)
        # print("Passwords matched: ",check_password_hashed) #true
        if not check_password_hashed:
            return jsonify({
                "message":"Invalid password"
            })
        #set access token to belong to user with the specific ID in the database
        access_token=create_access_token(identity=str(user_exists.id))
        #sent cookies with the request
        response=make_response(redirect(url_for("dashboard")))
        set_access_cookies(response,access_token)
        #redirect to dashboard if all is okay
        # return redirect(url_for("dashboard"))
        return response
    
    return render_template("login.html",form=form)
#dashboard
@app.route("/dashboard",methods=["POST","GET"])
@jwt_required()
def dashboard():
    #get user with the specific id
    user_id=get_jwt_identity()
    #fetch user from the database
    user=db.session.get(Users,int(user_id))
    # print("User: ",user)
    if not user:
        return redirect(url_for("login"))
    return render_template("dashboard.html",user=user)
@app.route("/")
def home():
    return render_template("home.html")
#logout
@app.route("/logout")
def logout():
    response=make_response(redirect(url_for('login')))
    unset_jwt_cookies(response)
    # return render_template("logout.html")
    return response
#no token provided
@jwt.unauthorized_loader
def _unauthorized_callback(reason):
    return redirect(url_for('login'))
#token provided but is invalid
@jwt.invalid_token_loader
def invalid_token_callback(reason):
    return redirect(url_for('login'))
#token has expired
@jwt.expired_token_loader
def expired_token_callback(jwt_header,jwt_payload):
    return redirect(url_for('login'))

#register form
class RegisterForm(FlaskForm):
    username=StringField("Username",validators=[InputRequired(),Length(min=4)])
    email=EmailField("Email address",validators=[InputRequired(),Email()])
    password=PasswordField("Password",validators=[InputRequired(),Length(min=8)])
    confirm_password=PasswordField("Confirm password",validators=[EqualTo("password",message="Passwords must match")])
    submit=SubmitField("Register")
#login form
class LoginForm(FlaskForm):
      username=StringField("Username",validators=[InputRequired(),Length(min=4)])
      password=PasswordField("Password",validators=[InputRequired(),Length(min=8)])
      submit=SubmitField("Login")
#database models
class Users(db.Model):
    __tablename__="Users"
    id=db.Column(db.Integer,primary_key=True)
    username=db.Column(db.String(50),nullable=False,unique=True)
    email=db.Column(db.String(100),nullable=False,unique=True)
    password=db.Column(db.String(255),nullable=False)
@app.shell_context_processor
def make_shell():
    return {
        "db":db,
        "Users":Users
    }
if __name__=="__main__":
    app.run(debug=True)