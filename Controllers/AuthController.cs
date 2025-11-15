using AuthAPsySociety.Domain;
using AuthAPsySociety.DTO;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace AuthAPsySociety.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController : ControllerBase
    {
        public static User user = new();

        [HttpPost("register")]
        public ActionResult<User> Register (UserDto userReq)
        {
            var passwordHashed = new PasswordHasher<User>()
                .HashPassword(user, userReq.Password);  

            user.UserName = userReq.UserName;
            user.PasswordHash = passwordHashed;

            return Ok(user);
        }

        [HttpPost("login")]
        public ActionResult<string> login (UserDto req)
        {
            if(user.UserName != req.UserName)
            {
                return BadRequest("User Not found");
            }
            
            if(new PasswordHasher<User>().VerifyHashedPassword(user,user.PasswordHash,req.Password) == PasswordVerificationResult.Failed)
            {
                return BadRequest("The Password is wrong");
            }
            string token = "Success";

            return Ok(token);
        }
    }
}
