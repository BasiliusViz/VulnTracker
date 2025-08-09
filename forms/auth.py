from flask import Blueprint, render_template, request, redirect, url_for, session
from forms.login import LoginForm

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        if form.username.data == 'admin' and form.password.data == 'admin':
            session['user'] = 'admin'
            return redirect(url_for('projects'))
    return render_template('login.html', form=form)

@auth_bp.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

