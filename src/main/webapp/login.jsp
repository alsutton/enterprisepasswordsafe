<%@ page language="java" contentType="text/html; charset=UTF-8" pageEncoding="UTF-8"%>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Enterprise Password Safe – Login</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/bootstrap.min.css">
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/bootstrap-theme.min.css">
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/eps.css">
    <script src="${pageContext.request.contextPath}/js/jquery.min.js"></script>
    <script src="${pageContext.request.contextPath}/js/bootstrap.min.js"></script>
</head>
<body class="container">
    <h2 class="text-center">Login</h2>
    <form method="post" action="j_security_check" class="form-signin">
        <div class="form-group">
            <label for="j_username">Username</label>
            <input type="text" class="form-control" id="j_username" name="j_username" required>
        </div>
        <div class="form-group">
            <label for="j_password">Password</label>
            <input type="password" class="form-control" id="j_password" name="j_password" required>
        </div>
        <button type="submit" class="btn btn-primary btn-block">Login</button>
    </form>
</body>
</html>
